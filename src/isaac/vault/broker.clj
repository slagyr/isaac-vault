(ns isaac.vault.broker
  (:require [isaac.vault.approval :as approval]
            [isaac.vault.approval-notice :as notice]
            [isaac.vault.call :as call]
            [isaac.vault.call-http :as call-http]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.execution :as execution]
            [isaac.vault.grants :as grants]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.length :as length]
            [isaac.vault.onepassword :as onepassword]
            [isaac.vault.request :as request]
            [isaac.vault.secret-cache :as cache]
            [isaac.vault.session :as session]
            [isaac.vault.store :as store])
  (:import (java.io Closeable)
           (java.sql Connection)
           (java.time Instant)
           (java.util.concurrent Semaphore)))

(def REQUEST_LIFETIME_MS 300000)
(def TERMINAL_STRIKE_LIMIT 5)
(def TERMINAL_LOCK_MS (* 15 60 1000))
(def RATE_WINDOW_MS 60000)
(def DEFAULT_MAX_PENDING 10)
(def DEFAULT_PER_ACTION_PER_MINUTE 5)
(def HTTP_ORIGIN_AUDIT_WINDOW_MS 60000)
(def MAX_CONCURRENT_CALLS 4)
(def DEFAULT_NAME "Isaac")

(defrecord Broker [conn lock requests limits recent origin-refusals clock verifier policy mac-key vault executor
                   issue-handle! witness! registration-ceremony setup-enrollment? device-challenges sessions call-recent call-slots call-transport secret-cache
                   browser-uses stream-uses name verified-grants notice-history]
  Closeable
  (close [_]
    (locking lock
      (.close ^Closeable secret-cache)
      (try (.close ^Closeable sessions) (finally (.close ^Connection conn))))))

(defn valid-policy? [[selector policy]]
  (and (vector? selector) (= 2 (count selector)) (map? policy)
       (let [[action site] selector
             {:keys [tier lease-seconds ref pin]} policy
             reusable? (#{"login" "call"} action)]
         (and (contains? request/ACTIONS action) (request/site? site)
              (string? ref) (not-empty ref) (approval/https-origin? pin)
              (or (not= "call" action) (call/policy? policy))
              (case tier
                :standing (and reusable? (nil? lease-seconds))
                :per-use (nil? lease-seconds)
                :lease (and reusable? (int? lease-seconds) (<= 1 lease-seconds length/MAX_LEASE_SECONDS))
                false)))))

(declare active-registrations)

(defn open!
  [{:keys [db-path approval-origin credentials clock policy mac-key vault executor issue-handle! witness! enrollment
           max-pending per-action-per-minute call-transport name]
    :or {max-pending DEFAULT_MAX_PENDING per-action-per-minute DEFAULT_PER_ACTION_PER_MINUTE
         name DEFAULT_NAME clock #(Instant/now) issue-handle! #(str "s-" (integrity/nonce))}}]
  (when-not (and (request/plain-text? 40 name) (string? db-path) (not-empty db-path)
                 (bytes? mac-key) (= 32 (alength ^bytes mac-key))
                 (ifn? vault)
                 (or (and (ifn? (:navigate! executor)) (or (ifn? (:perform! executor)) (ifn? (:guide! executor))))
                     (and (nil? executor) (every? #(= "call" (ffirst %)) policy)))
                 (map? policy) (every? valid-policy? policy)
                 (pos-int? max-pending) (pos-int? per-action-per-minute))
    (throw (ex-info "invalid broker configuration" {})))
  (when (and enrollment (seq credentials)) (throw (ex-info "enrollment requires an empty credential config" {})))
  (let [verifier (approval/verifier approval-origin credentials)
        conn (store/open! db-path)]
    (try
      (let [ceremony (enrollment/open conn approval-origin enrollment #(.toEpochMilli ^Instant (clock)) witness!
                                      (fn [tx id count] (grants/advance-counter! tx mac-key id count)))
            ceremony (assoc ceremony :active-keys #(active-registrations % verifier))]
        (->Broker conn (Object.) (atom {}) {:max-pending max-pending :per-action-per-minute per-action-per-minute}
                  (atom {}) (atom {}) clock verifier policy (aclone ^bytes mac-key) vault executor issue-handle! witness!
                  ceremony (some? enrollment) (atom {})
                  (session/open executor) (atom {}) (Semaphore. MAX_CONCURRENT_CALLS) call-transport
                  (cache/open #(.toEpochMilli ^Instant (clock))) (atom {}) (atom {}) name (grants/verification-cache)
                  (atom (notice/history))))
      (catch Exception e (.close conn) (throw e)))))

(defn- active-registrations [conn verifier]
  (locking conn
    (let [enrolled (store/active-keys conn)]
      (if (empty? (:entries verifier))
        enrolled
        (let [revoked (into (store/revoked-key-ids conn) (map :id) enrolled)]
          (into enrolled (remove #(revoked (:id %))) (vals (:entries verifier))))))))

(defn- current-verifier [{:keys [conn verifier setup-enrollment? verified-grants]}]
  (let [registrations (active-registrations conn verifier)]
    (assoc (if (and (not setup-enrollment?) (= (count registrations) (count (:entries verifier)))
                    (every? (set (vals (:entries verifier))) registrations))
             verifier
             (approval/verifier (:origin verifier) registrations))
           :verified-grants verified-grants)))

(defn- transaction! [{:keys [conn witness! clock]} f] (store/transaction! conn witness! clock f))

(defn- now-ms [broker] (.toEpochMilli ^Instant ((:clock broker))))

(defn- authorization-active? [{:keys [conn mac-key requests policy] :as broker} {:keys [authorization]}]
  (locking conn
    (and (not (get-in @requests [(:terminal-id authorization) :terminal-ended?]))
         (grants/usable? conn mac-key (current-verifier broker) policy authorization (now-ms broker)))))

(defn- refresh-retention! [{:keys [conn mac-key policy requests secret-cache browser-uses stream-uses] :as broker} ref]
  (let [now (now-ms broker)
        selectors (filter #(= ref (:ref (val %))) policy)
        terminal-expiry (reduce max 0 (for [row (vals @requests)
                                            :when (and (:terminal-call row) (= ref (get-in row [:policy :ref])))]
                                        (:expires row)))
        [grant-expiry use-expiry]
        (locking conn
          (let [verifier (current-verifier broker)]
            [(grants/live-until conn mac-key verifier selectors now)
             (reduce max 0 (for [[_ {:keys [alias authorization]}] (concat @browser-uses @stream-uses)
                                 :when (and (= ref alias) (grants/usable? conn mac-key verifier policy authorization now))]
                             (:expires-at authorization)))]))]
    (cache/approved-until! secret-cache ref (max grant-expiry terminal-expiry use-expiry))))

(defn- resolve-secret! [{:keys [secret-cache vault]} ref fields {:keys [remaining] :as options}]
  (if-let [fields (or fields (onepassword/default-fields vault ref))]
    (cache/read! secret-cache ref fields remaining #(onepassword/read! vault ref (set %) options))
    ;; Legacy injected readers without field metadata are still supported.
    {:values (onepassword/read! vault ref nil options)}))

(defn- read-browser! [{:keys [secret-cache] :as broker} row fields remaining authorized?]
  (when (authorized?)
    (let [tickets (:secret-tickets row)
          {:keys [values] used :tickets} (resolve-secret! broker (get-in row [:policy :ref]) fields
                                                       {:id (:id row) :clock (:clock broker) :remaining remaining})]
      (locking tickets
        (if (and (some? @tickets) (authorized?))
          (do (swap! tickets merge used) values)
          (do (cache/discard! secret-cache used) nil))))))

(defn- begin-browser-use! [{:keys [lock browser-uses] :as broker} {:keys [id authorization authorized-at policy] :as row}]
  (when (or (:terminal-id authorization) (= :per-use (:tier authorization)))
    (locking lock
      (when (authorization-active? broker row)
        (swap! browser-uses assoc id {:alias (:ref policy)
                                      :authorization (update authorization :expires-at min
                                                             (+ authorized-at session/LIFETIME_MS))})
        (refresh-retention! broker (:ref policy))))))

(defn- end-browser-use! [{:keys [lock secret-cache browser-uses] :as broker}
                         {:keys [id policy secret-tickets]} discard?]
  (locking secret-tickets
    (let [[tickets _] (reset-vals! secret-tickets nil)]
      (when discard? (cache/discard! secret-cache tickets))))
  (locking lock
    (let [[before _] (swap-vals! browser-uses dissoc id)
          ref (:ref policy)]
      (when (and (contains? before id) (some #{ref} (cache/aliases secret-cache)))
        (refresh-retention! broker ref)))))

(defn- expired? [now {:keys [expires status]}]
  (and (= "pending" status) (<= expires now)))

(defn- read-status [now {:keys [status guided-state authorized-at] :as row}]
  (let [reply (select-keys row [:status :result])]
    (cond
      (expired? now row) {:status "expired"}
      (= "executing" status) {:status "pending"}
      guided-state (case @guided-state
                     :finished (assoc reply :result "sign-in finished")
                     :closed (assoc reply :result "sign-in closed")
                     :expired (assoc reply :result "sign-in expired")
                     (if (<= (+ authorized-at session/LIFETIME_MS) now)
                       (assoc reply :result "sign-in expired")
                       reply))
      :else reply)))

(defn status [broker id]
  (if-let [row (get @(:requests broker) id)] (read-status (now-ms broker) row) {:error "unknown request"}))

(defn- pending? [now row]
  (and (= "pending" (:status row)) (not (expired? now row))))

(defn page-now [broker] (now-ms broker))

(defn- waiting-at [broker now]
  (->> @(:requests broker) vals (filter #(pending? now %)) (sort-by (juxt :expires :id))))

(defn waiting-rows [broker] (waiting-at broker (now-ms broker)))

(defn request-row [broker id]
  (when-let [row (get @(:requests broker) id)]
    (cond-> row (expired? (now-ms broker) row) (assoc :status "expired"))))

(defn- managed-uses [{:keys [browser-uses stream-uses sessions]}]
  (concat (vals @browser-uses) (vals @stream-uses)
          (for [{:keys [request expires]} (vals @(:entries sessions))]
            {:authorization (update (:authorization request) :expires-at min expires)})))

(defn- live-uses [uses id-key]
  (reduce (fn [acc {:keys [authorization]}]
            (if-let [id (get authorization id-key)]
              (update acc id (fnil max 0) (:expires-at authorization)) acc))
          {} uses))

(defn- terminal-approvals [requests now in-use]
  (for [{:keys [id action params authorized-at terminal-call expires terminal-ended?]} (vals requests)
        :when (and (not terminal-ended?) authorized-at)
        :let [ends (if terminal-call expires (get in-use id 0))]
        :when (< now ends)]
    {:id id :action action :site (:site params) :granted-at authorized-at :expires-at ends
     :tier :per-use :uses (if terminal-call 0 1)}))

(defn- passkey-approvals [{:keys [conn mac-key policy] :as broker} now uses]
  (grants/approved conn mac-key (current-verifier broker) policy now (live-uses uses :id)))

(defn approved [{:keys [conn lock requests] :as broker}]
  (locking lock
    (locking conn
      (let [now (now-ms broker)
            uses (vec (managed-uses broker))
            stored (passkey-approvals broker now uses)]
        (into (mapv #(dissoc % :credential) stored)
              (terminal-approvals @requests now (live-uses uses :terminal-id)))))))

(defn- approval-counts [broker]
  (frequencies (map :credential (passkey-approvals broker (now-ms broker) (managed-uses broker)))))

(defn devices [{:keys [conn lock verifier] :as broker}]
  (locking lock
    (locking conn
      (let [dates (store/device-dates conn)
            counts (approval-counts broker)]
        (->> (active-registrations conn verifier)
             (map (fn [{:keys [id label]}]
                    (assoc (dates id) :label label :approvals (get counts id 0))))
             (sort-by :label)
             vec)))))

(defn- pending-summary [{:keys [id expires] :as row}]
  {:id id :summary (request/summary row) :expires (str (Instant/ofEpochMilli expires))})

(defn pending [{:keys [lock name] :as broker}]
  (locking lock
    (let [now (now-ms broker)
          vault-name (when (not= DEFAULT_NAME name) name)]
      (mapv #(assoc (pending-summary %) :message (notice/message vault-name now %) :quiet (nil? (:noticed-at %)))
            (waiting-at broker now)))))

(defn pending-request [broker id]
  (let [row (get @(:requests broker) id)]
    (when (pending? (now-ms broker) row)
      (assoc (pending-summary row) :passkey-duration (approval/passkey-duration (:policy row))))))

(defn challenge-options
  ([broker id]
   (let [row (get @(:requests broker) id)]
     (when (pending? (now-ms broker) row)
       (approval/options-json (current-verifier broker)
                              (approval/challenge (assoc row :length (:requested-length row)))))))
  ([{:keys [lock requests] :as broker} id choice]
   (locking lock
     (let [row (get @requests id)]
       (when (and (pending? (now-ms broker) row) (length/allowed? (:policy row) choice))
         ;; Keep only the newest browser challenge for each of the at most six choices.
         (let [nonce (integrity/nonce)
               challenge (approval/challenge (assoc row :length choice :nonce nonce))]
           (swap! requests assoc-in [id :browser-nonces choice] nonce)
           (approval/options-json (current-verifier broker) challenge)))))))

(defn- action-event [{:keys [id action params]} event]
  {:event event :id id :action action :site (:site params)})

(defn- finish! [{:keys [requests] :as broker} {:keys [id] :as row} {:keys [reason] :as result}]
  (transaction! broker
    #(store/audit! % (cond
                     reason (assoc (action-event row :action/failed) :reason reason)
                     (:guided-state row) (action-event row :sign-in/opened)
                     :else (action-event row :action/executed))))
  (swap! requests assoc id (merge (dissoc row :secret-tickets) (dissoc result :reason))))

(defn- complete! [{:keys [lock requests executor issue-handle! sessions] :as broker}
                  {:keys [id policy authorized-at action] :as request}]
  (let [tickets (atom {})
        row (cond-> (assoc request :secret-tickets tickets)
              ;; The request deadline limits claiming a per-use approval, not the claimed browser use.
              (and (= :per-use (get-in request [:authorization :tier])) (get-in request [:authorization :credential]))
              (assoc-in [:authorization :expires-at] (+ authorized-at session/LIFETIME_MS)))
        published? (volatile! false)
        ended! #(end-browser-use! broker row (not= :finished %))
        retain! (fn [handle context result guided?]
                  (locking lock
                    (let [row (cond-> row guided? (assoc :guided-state (atom :open)))
                          now (now-ms broker)]
                      (when-not (authorization-active? broker row)
                        (throw (ex-info "approval ended" {})))
                      (session/put! sessions handle context row
                                    (min (+ (if guided? authorized-at now) session/LIFETIME_MS)
                                         (get-in row [:authorization :expires-at]))
                                    now guided? ended!)
                      (try
                        (finish! broker row result)
                        (vreset! published? true)
                        (catch Exception e (session/drop! sessions handle :closed) (throw e))))))
        job (merge (select-keys row [:action :params]) (select-keys policy [:ref :pin]))
        authorized? #(authorization-active? broker row)
        remaining #(- (min (+ authorized-at session/LIFETIME_MS) (get-in row [:authorization :expires-at]))
                      (now-ms broker))
        read! (fn [_ & [fields]] (read-browser! broker row fields remaining authorized?))
        guided? (and (= action "login") (:guide! executor))]
    (begin-browser-use! broker row)
    (let [result (if guided?
                   (execution/open-sign-in! executor issue-handle! job retain!)
                   (execution/run! read! executor issue-handle! job retain!))]
      (try
        (when-not @published? (finish! broker row result))
        (:status result)
        (catch Exception _
          (swap! requests assoc id (assoc request :status "failed" :result "execution failed"))
          "failed")
        (finally
          (when-not (and guided? @published?)
            (end-browser-use! broker row (and (= action "login") (= "failed" (:status result))))))))))

(defn collect-session! [{:keys [sessions] :as broker} id]
  (session/collect! sessions id (now-ms broker) #(authorization-active? broker %)
                   (fn [{:keys [id params]}]
                     (transaction! broker #(store/audit! % {:event :session/collected :id id :site (:site params)})))))

(defn guide! [{:keys [sessions] :as broker} handle command]
  (session/guide! sessions handle command (:clock broker)
                  #(authorization-active? broker %)
                  (fn [row field remaining authorized?]
                    (get (read-browser! broker row #{field} remaining authorized?) field))
                  (fn [{:keys [id params]} op label]
                    (transaction! broker
                      #(store/audit! % (cond-> {:event (keyword "sign-in" op) :id id :site (:site params) :sign-in handle}
                                         label (assoc :field label)))))
                  (fn [row]
                    (transaction! broker #(store/audit! % (action-event row :action/executed))))))

(defn- throttle! [broker intent error reason]
  (transaction! broker #(store/audit! % {:event :request/throttled :reason reason
                                         :action (:action intent) :site (get-in intent [:params :site])}))
  {:error error})

(defn- create-row! [{:keys [mac-key verifier] :as broker} intent policy now]
  (transaction! broker
    (fn [tx]
      (let [row (assoc intent :id (store/next-id! tx) :policy policy :nonce (integrity/nonce)
                       :origin (:origin verifier) :created-at now :expires (+ now REQUEST_LIFETIME_MS))]
        (store/audit! tx (action-event row :request/created))
        (if-let [authorization (when (not= "call" (:action row))
                                  (grants/reusable! tx mac-key (current-verifier broker) row now))]
          (assoc row :status "executing" :authorized-at now :authorization authorization)
          (assoc row :status "pending"))))))

(defn- matching-pending [{:keys [requests]} now row]
  (let [scope (notice/scope row)]
    (filter #(and (pending? now %) (= scope (notice/scope %))) (vals @requests))))

(defn- open-notice! [{:keys [notice-history] :as broker} now row]
  (if (or (some :noticed-at (matching-pending broker now row))
          (notice/within-window? @notice-history now row))
    row
    (do (swap! notice-history notice/remember now row)
        (assoc row :noticed-at now))))

(defn- quiet-notice! [requests row]
  (when (:noticed-at row)
    (swap! requests update (:id row) dissoc :noticed-at)))

(defn- approval-notice! [{:keys [requests notice-history] :as broker} now row]
  (let [[oldest & others] (sort-by notice/request-number (matching-pending broker now row))]
    (if oldest
      (when-not (:noticed-at oldest)
        ;; Promoting a repeat starts a new window. Reusing a grant for an already
        ;; loud request does not keep extending that request's notification window.
        (doseq [other others] (quiet-notice! requests other))
        (swap! notice-history notice/remember now oldest)
        (swap! requests assoc-in [(:id oldest) :noticed-at] now))
      (swap! notice-history notice/clear row))))

(defn- denial-notice! [{:keys [requests notice-history] :as broker} now row]
  (swap! notice-history notice/remember now row)
  (doseq [waiting (matching-pending broker now row)] (quiet-notice! requests waiting)))

(defn- create! [{:keys [requests limits recent lock] :as broker} {:keys [action] :as intent} policy]
  (locking lock
    (let [now (now-ms broker)
          within-window (filterv #(< (- now %) RATE_WINDOW_MS) (get @recent action))]
      (cond
        (<= (:max-pending limits) (count (filter #(pending? now %) (vals @requests))))
        (throttle! broker intent "too many pending" "pending-cap")

        (<= (:per-action-per-minute limits) (count within-window))
        (throttle! broker intent "rate limited" "rate-limit")

        :else
        (let [created (create-row! broker intent policy now)
              row (if (= "pending" (:status created)) (open-notice! broker now created) created)]
          (swap! recent assoc action (conj within-window now))
          (swap! requests assoc (:id row) row)
          (when (= "executing" (:status row))
            (approval-notice! broker now row)
            (refresh-retention! broker (:ref policy)))
          row)))))

(defn- call-grant [{:keys [mac-key] :as broker} intent now]
  (let [row (transaction! broker #(grants/active! % mac-key (current-verifier broker) intent now))]
    (or (when row {:id (:id row)})
        (some (fn [row]
                (when (and (:terminal-call row) (= (:policy intent) (:policy row))
                           (= (:params intent) (:params row)) (< now (:expires row)))
                  {:id (:id row) :terminal? true}))
              (vals @(:requests broker))))))

(defn- ask-call! [{:keys [requests] :as broker} intent now]
  (let [{:keys [policy params requested-length crew local-pass-name]} intent]
    (if-let [existing (some #(when (and (= "call" (:action %)) (= params (:params %)) (= policy (:policy %))
                                       (= local-pass-name (:local-pass-name %))
                                       (or (nil? requested-length) (= requested-length (:requested-length %)))
                                       (or (nil? crew) (= crew (:crew %))) (pending? now %)) %)
                            (vals @requests))]
      (select-keys existing [:id :status])
      (select-keys (create! broker (dissoc intent :policy) policy) [:id :status :error]))))

(defn request! [broker action params]
  (let [{:keys [error] :as intent} (request/validate action params)]
    (if error intent
        (if-let [policy (get (:policy broker) [action (:site params)])]
          (cond
            (and (:requested-length intent) (not (length/allowed? policy (:requested-length intent))))
            {:error "length not allowed"}
            (= "call" action)
            (locking (:lock broker)
              (let [now (now-ms broker)
                    intent (assoc intent :policy policy)]
                (if-let [grant (call-grant broker intent now)]
                  (do (approval-notice! broker now intent) {:id (:id grant) :status "approved"})
                  (ask-call! broker intent now))))
            :else (let [{:keys [id status] :as row} (create! broker intent policy)]
              (if (:error row) row {:id id :status (if (= "executing" status) (complete! broker row) status)})))
          {:error "unknown site"}))))

(defn- reserve-call! [{:keys [call-recent lock] :as broker} intent]
  (locking lock
    (let [now (now-ms broker)
          site (get-in intent [:params :site])
          recent (filterv #(< (- now %) RATE_WINDOW_MS) (get @call-recent site))]
      (if-let [grant (call-grant broker intent now)]
        (if (<= (get-in intent [:policy :calls-per-minute] call/DEFAULT_CALLS_PER_MINUTE) (count recent))
          {:reply {:error "call rate limited"}}
          (do (refresh-retention! broker (get-in intent [:policy :ref]))
              (swap! call-recent assoc site (conj recent now))
              {:grant grant}))
        {:reply (ask-call! broker intent now)}))))

(defn- claim-call! [{:keys [mac-key lock requests] :as broker} intent {:keys [id terminal?]} on-claim!]
  (locking lock
    (let [now (now-ms broker)
          claimed? (if terminal?
                     (let [row (get @requests id)]
                       (when (and (:terminal-call row) (< now (:expires row)))
                         (swap! requests update id dissoc :terminal-call)
                         {:expires-at (:expires row) :terminal-id id}))
                     (transaction! broker #(grants/claim-call! % mac-key (current-verifier broker) intent now id)))]
      (when claimed?
        (approval-notice! broker now intent)
        (when on-claim! (on-claim! claimed?))
        (when (or terminal? (= :per-use (:tier claimed?)))
          (refresh-retention! broker (get-in intent [:policy :ref])))
        claimed?))))

(defn- audit-call! [broker site {:keys [method path]} redact code]
  ;; Method and path came from the agent. Even a coincidental match must not publish a credential.
  (try
    (transaction! broker #(store/audit! % {:event :call/answered :site (call-http/scrub redact site)
                                           :method (call-http/scrub redact method) :path (call-http/scrub redact path)
                                           :code code}))
    (catch Exception _ (.println System/err (json/write-json {:event "call/audit-failed"})))))

(defn- resolve-call-key! [broker ref id]
  (let [deadline (+ (System/nanoTime) (* 1000000 onepassword/TIMEOUT_MS))]
    (try (resolve-secret! broker ref [:key] {:id id :clock (:clock broker)
                                              :remaining #(quot (- deadline (System/nanoTime)) 1000000)})
         (catch Exception _ nil))))

(defn- key-value? [key]
  (and (string? key) (re-matches #"[!-~](?:[ -~]*[!-~])?" key)))

(defn- send-call! [{:keys [secret-cache call-transport] :as broker} {:keys [policy params] :as intent} call grant]
  (let [{:keys [values tickets]} (resolve-call-key! broker (:ref policy) (:id grant))
        key (:key values)]
    (if-not (key-value? key)
      {:error "call key unavailable"}
      (let [state (atom {})
            transport (merge policy (select-keys call-transport [:ssl :timeout-ms])
                             {:reject-key! #(cache/discard! secret-cache tickets)})
            reply (call-http/send! transport call key #(claim-call! broker intent grant nil) state)]
        (when (:sent? @state)
          (audit-call! broker (:site params) call (call-http/redactor key) (:code reply)))
        reply))))

(defn call! [{:keys [policy ^Semaphore call-slots] :as broker} site args]
  (let [settings (when (request/site? site) (get policy ["call" site]))
        prepared (call/prepare args)]
    (cond
      (not (request/site? site)) {:error "invalid site"}
      (nil? settings) {:error "unknown site"}
      (:error prepared) prepared
      (not (call/allowed? settings prepared)) {:error "call not allowed"}
      (not (.tryAcquire call-slots)) {:error "calls busy"}
      :else (try
              (let [intent {:action "call" :params {:site site} :policy settings}
                    {:keys [grant reply]} (reserve-call! broker intent)]
                (or reply (send-call! broker intent prepared grant)))
              (finally (.release call-slots))))))

(defn prepare-stream! [{:keys [policy secret-cache] :as broker} site target pass-name]
  (let [settings (get policy ["call" site])]
    (if-not (and (:allowed-calls settings) (not (:error target)) (call/allowed? settings target))
      {:reply {:error "call not allowed"}}
      ;; This is display metadata, not part of :params or the grant scope.
      (let [intent {:action "call" :params {:site site} :policy settings :local-pass-name pass-name}
            {:keys [grant reply]} (reserve-call! broker intent)]
        (if reply {:reply reply}
            (let [field [(:ref settings) :key]
                  {:keys [values tickets]} (resolve-call-key! broker (first field) (:id grant))
                  key (:key values)]
              (if-not (key-value? key) {:reply {:error "call key unavailable"}}
                      {:intent intent :grant grant :key key :generation (get tickets field)
                       :key-live? #(cache/live-ticket? secret-cache field (get tickets field))
                       :discard-key! #(cache/discard! secret-cache tickets)})))))))

(defn claim-stream! [broker intent grant stop! expires-at]
  (claim-call! broker intent grant
               (fn [authorization]
                 (vreset! expires-at (:expires-at authorization))
                 (swap! (:stream-uses broker) assoc stop!
                        {:authorization authorization :alias (get-in intent [:policy :ref])}))))

(defn finish-stream! [{:keys [lock stream-uses secret-cache] :as broker} stop!]
  (locking lock
    (let [[before _] (swap-vals! stream-uses dissoc stop!)
          ref (get-in before [stop! :alias])]
      (when (and ref (some #{ref} (cache/aliases secret-cache))) (refresh-retention! broker ref)))))

(defn audit-stream! [broker {:keys [site method path code bytes pass outcome]} redact]
  (try
    (transaction! broker #(store/audit! % {:event :call/streamed :outcome outcome
                                           :site (redact site) :method (redact method) :path (redact path)
                                           :code code :bytes bytes :pass (redact pass)}))
    (catch Exception _ (.println System/err (json/write-json {:event "call/audit-failed"})))))

(defn- refuse! [tx id reason]
  (store/audit! tx {:event :request/refused :id id :reason reason})
  nil)

(defn record-http-origin-refusal! [{:keys [origin-refusals] :as broker} operation id]
  ;; One sample per operation per minute, regardless of the IDs or headers sent.
  (when (#{"approve" "deny" "end"} operation)
    (locking origin-refusals
      (let [now (now-ms broker)
            last-sample (get @origin-refusals operation)]
        (when (or (nil? last-sample) (<= HTTP_ORIGIN_AUDIT_WINDOW_MS (- now last-sample)))
          (swap! origin-refusals assoc operation now)
          (transaction! broker #(store/audit! % {:event :request/refused :id id :operation operation
                                                 :reason "bad-http-origin"})))))))

(defn- authorize! [tx {:keys [mac-key] :as broker} {:keys [id status policy length] :as row} proof]
  (cond
    (not= "pending" status) (refuse! tx id "not-pending")
    (expired? (now-ms broker) row) (refuse! tx id "expired")
    (and length (not (length/allowed? policy length))) (refuse! tx id "bad-length")
    :else
    (let [verified (approval/verify (current-verifier broker) (approval/challenge row) proof #(grants/prior-count tx mac-key %))
          now (now-ms broker)]
      (cond
        (expired? now row) (refuse! tx id "expired")
        (:reason verified) (refuse! tx id (:reason verified))
        :else
        (do
          (grants/advance-counter! tx mac-key (:credential verified) (:count verified))
          (store/record-key-approval! tx (:credential verified) now)
          (let [authorization (or (grants/issue-and-claim! tx mac-key (select-keys row [:id :action :params :nonce :expires :origin :policy :length])
                                                               proof verified now)
                                  (throw (ex-info "grant already claimed" {})))]
            (store/audit! tx (assoc (action-event row :request/approved) :key (:label verified)))
            (if (= "call" (:action row)) (assoc row :status "approved" :approved? true :authorization authorization)
                (assoc row :status "executing" :approved? true :authorized-at now :authorization authorization))))))))

(defn approve!
  ([broker id proof] (approve! broker id nil proof))
  ([{:keys [lock requests] :as broker} id choice proof]
   (let [execution (locking lock
                     (when-let [row (get @requests id)]
                       (let [nonce (when choice (get-in row [:browser-nonces choice]))
                             attempt (cond-> (assoc row :length (or choice (:requested-length row)))
                                       nonce (assoc :nonce nonce))
                             claimed (transaction! broker
                                       #(if (and choice (nil? nonce))
                                          (refuse! % id "bad-challenge")
                                          (authorize! % broker attempt proof)))]
                         (when claimed
                           (swap! requests assoc id (dissoc claimed :browser-nonces))
                           (approval-notice! broker (now-ms broker) claimed)
                           (refresh-retention! broker (get-in claimed [:policy :ref]))
                           claimed))))]
     (if execution (do (when-not (= "call" (:action execution)) (complete! broker execution)) "approved") "refused"))))

(defn- terminal-locked? [now {:keys [locked-until]}]
  (and locked-until (< now locked-until)))

(defn terminal-prompt [{:keys [conn] :as broker} id]
  (cond
    (terminal-locked? (now-ms broker) (store/terminal-attempts conn)) {:status "locked"}
    :else (if-let [row (pending-request broker id)]
            (select-keys row [:summary :passkey-duration])
            {:error "unknown request"})))

(defn- authorize-terminal! [tx broker id row verify!]
  (let [now (now-ms broker)
        {:keys [strikes locked-until] :as attempts} (store/terminal-attempts tx)]
    (cond
      (terminal-locked? now attempts) "locked"
      (not (pending? now row)) "refused"
      (not (verify!))
      (let [strikes (inc (if locked-until 0 (or strikes 0)))
            lock-until (when (= TERMINAL_STRIKE_LIMIT strikes) (+ (now-ms broker) TERMINAL_LOCK_MS))]
        (store/save-terminal-attempts! tx strikes lock-until)
        (refuse! tx id "bad-passphrase")
        (if lock-until "locked" "refused"))
      :else
      (do
        (store/clear-terminal-attempts! tx)
        (if (pending? (now-ms broker) row)
          (do (store/audit! tx (assoc (action-event row :request/approved) :key "terminal"))
              (if (= "call" (:action row)) (assoc row :status "approved" :approved? true :terminal-call true :length "once" :authorized-at now)
                (let [now (now-ms broker)]
                  (assoc row :status "executing" :approved? true :length "once" :authorized-at now
                         :authorization {:terminal-id id :expires-at (+ now session/LIFETIME_MS)}))))
          "refused")))))

(defn approve-terminal! [{:keys [lock requests] :as broker} id verify!]
  (let [outcome (locking lock
                  (let [row (get @requests id)
                        outcome (transaction! broker #(authorize-terminal! % broker id row verify!))]
                    (when (map? outcome)
                      (swap! requests assoc id outcome)
                      (approval-notice! broker (now-ms broker) outcome)
                      (refresh-retention! broker (get-in outcome [:policy :ref])))
                    outcome))]
    ;; No assertion exists to re-verify on grant reuse; terminal approval authorizes this request only.
    (if (map? outcome) (do (when-not (= "call" (:action outcome)) (complete! broker outcome)) "approved") outcome)))

(defn deny! [{:keys [lock requests] :as broker} id]
  (locking lock
    (let [row (get @requests id)
          now (now-ms broker)]
      (if (pending? now row)
        (do (transaction! broker #(store/audit! % (action-event row :request/denied)))
            (swap! requests assoc-in [id :status] "denied")
            (denial-notice! broker now row)
            "denied")
        "refused"))))

(defn- revoke! [{:keys [lock secret-cache stream-uses] :as broker} revoke!]
  (locking lock
    (when (revoke!)
      (doseq [[id {:keys [request]}] @(:entries (:sessions broker))
              :when (not (authorization-active? broker request))]
        (session/drop! (:sessions broker) id :closed))
      (doseq [ref (cache/aliases secret-cache)] (refresh-retention! broker ref))
      (doseq [[stop! row] @stream-uses :when (not (authorization-active? broker row))] (stop!))
      true)))

(defn revoke-grant! [{:keys [mac-key requests] :as broker} id]
  (revoke! broker
           #(if (some (fn [approval] (= id (:id approval)))
                      (terminal-approvals @requests (now-ms broker) (live-uses (managed-uses broker) :terminal-id)))
              (do (transaction! broker (fn [tx] (store/audit! tx (action-event (get @requests id) :grant/revoked))))
                  (swap! requests update id (fn [row] (assoc (dissoc row :terminal-call) :terminal-ended? true)))
                  true)
              (transaction! broker (fn [tx] (grants/revoke! tx mac-key id))))))

(defn- retire-key! [tx {:keys [id label] :as registration} signer]
  (when (store/revoke-configured-key! tx registration)
    (store/audit! tx (cond-> {:event :key/revoked :key label} signer (assoc :by signer)))
    id))

(defn- revoke-device! [{:keys [conn registration-ceremony] :as broker} retire!]
  (revoke! broker
           #(locking conn
              (when-let [id (transaction! broker retire!)]
                (enrollment/void-page-code! registration-ceremony id)
                true))))

(defn revoke-key! [{:keys [verifier] :as broker} selector]
  (revoke-device! broker
    (fn [tx]
      (let [matches (filter (fn [{:keys [id label]}] (or (= label selector) (= id selector)))
                            (active-registrations tx verifier))]
        (when (= 1 (count matches)) (retire-key! tx (first matches) nil))))))

(def MAX_DEVICE_CHALLENGES 32)

(defn- device-target [keys purpose label]
  (when (approval/label? label)
    (case purpose
      "add" (when (and (<= 1 (count keys) (dec enrollment/PAGE_LIMIT)) (enrollment/label-available? keys label))
              {:label label})
      "remove" (when (> (count keys) 1)
                 (let [matches (filter #(= label (:label %)) keys)]
                   (when (= 1 (count matches)) (select-keys (first matches) [:id :label]))))
      nil)))

(defn device-options! [{:keys [conn lock verifier device-challenges] :as broker} purpose label]
  (locking lock
    (locking conn
      (when-let [target (device-target (active-registrations conn verifier) purpose label)]
        (let [now (now-ms broker)
              expires (+ now enrollment/LIFETIME_MS)
              n (when (= "remove" purpose) (get (approval-counts broker) (:id target) 0))
              challenge (integrity/hash-edn ["isaac-vault/devices/v1" purpose target (:origin verifier)
                                             (integrity/nonce) expires n])]
          (swap! device-challenges
                 (fn [pending]
                   (into {challenge {:purpose purpose :target target :expires expires :approvals n}}
                         (take (dec MAX_DEVICE_CHALLENGES))
                         (sort-by (comp :expires val) > (filter #(< now (:expires (val %))) pending)))))
          (cond-> (json/read-json (approval/options-json (current-verifier broker) challenge))
            n (assoc "approvals" n)))))))

(defn- verify-device! [tx {:keys [mac-key verifier] :as broker} pending purpose label challenge proof]
  (let [{:keys [target expires approvals]} pending
        same-target? #(= target (device-target (active-registrations tx verifier) purpose label))]
    (when (and pending (= purpose (:purpose pending)) (= label (:label target))
               (< (now-ms broker) expires) (same-target?))
      (let [{:keys [reason credential count] signer :label}
            (approval/verify (current-verifier broker) challenge proof #(grants/prior-count tx mac-key %))]
        (when (and (not reason) (< (now-ms broker) expires)
                   (or (nil? approvals) (<= (get (approval-counts broker) (:id target) 0) approvals)))
          (grants/advance-counter! tx mac-key credential count)
          (if (= "remove" purpose)
            (when-let [registration (some #(when (= (:id target) (:id %)) %) (active-registrations tx verifier))]
              (retire-key! tx registration signer))
            {:id credential :label signer}))))))

(defn confirm-device! [{:keys [conn lock registration-ceremony device-challenges] :as broker} purpose label challenge proof]
  (locking lock
    (let [[pending _] (swap-vals! device-challenges dissoc challenge)
          verify! #(verify-device! % broker (get pending challenge) purpose label challenge proof)]
      (case purpose
        "add" (locking conn
                (when-let [signer (transaction! broker verify!)]
                  {:status "issued" :code (enrollment/issue-page! registration-ceremony label signer)}))
        "remove" (when (revoke-device! broker verify!) {:status "removed"})
        nil))))
