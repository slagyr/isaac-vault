(ns isaac.vault.features.helpers
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [gherclj.core :as g]
            [isaac.agent.approval.cli]
            [isaac.agent.approval.registry :as approvals]
            [isaac.foundation.cli.api :as cli-api]
            [isaac.foundation.config.api :as config-api]
            [isaac.vault.api :as api]
            [isaac.vault.approval :as approval]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.browser :as browser]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.client.module :as module]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.length :as length]
            [isaac.vault.main :as cli]
            [isaac.vault.terminal :as terminal]
            [isaac.vault.features.browser-fixture :as browser-fixture]
            [isaac.vault.features.setup-helpers :as setup-helpers]
            [isaac.vault.broker :as broker]
            [isaac.vault.store :as store])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.time Instant)
           (java.util.concurrent Callable CountDownLatch Executors TimeUnit)))

(defn clock! [instant]
  (if-let [clock (g/get :clock)]
    (reset! clock (Instant/parse instant))
    (g/assoc! :clock (atom (Instant/parse instant)))))

(defn origin! [origin] (g/assoc! :origin origin))

(defn- kv [{:keys [headers rows]}]
  (into {} (map (fn [[k v]] [(keyword k) v])) (cons headers rows)))

(defn- records [{:keys [headers rows]}]
  (mapv #(zipmap (map keyword headers) %) rows))

(defn limits! [table]
  (g/assoc! :limits (update-vals (first (records table)) parse-long)))

(defn passphrase! [value] (g/assoc! :initial-passphrase value))
(defn type-passphrase! [value] (g/assoc! :typed value :terminal? true))

(defn vault! [table]
  (g/assoc! :vault (into {} (map (juxt :ref #(dissoc % :ref))) (records table))))

(defn- lease-seconds [lease]
  (when-let [[_ n unit] (re-matches #"([0-9]+)([md])" (or lease ""))]
    (* (parse-long n) ({"m" 60 "d" 86400} unit))))

(defn policy! [table]
  (g/assoc! :policy
            (into {} (for [{:keys [action site tier lease]} (records table)]
                       [[action site]
                        (cond-> {:tier (keyword tier) :pin (g/get-in [:vault site :origin]) :ref site}
                          (not-empty lease) (assoc :lease-seconds (lease-seconds lease)))]))))

(def DEVICE_FIXTURE_CODE "fixture-devices-setup")

(defn- devices-feature? []
  (str/ends-with? (:source g/*step-context*) "devices.feature"))

(declare client-call)

(defn register-device! [label code supplied-label]
  (let [origin (g/get :origin)
        post! (fn [path body] (json/read-json (last (client-call origin "POST" path (json/write-json body)))))
        options (post! "/register/options" (cond-> {:code code} supplied-label (assoc :label supplied-label)))]
    (if-let [public-key (get options "publicKey")]
      (let [key (auth/create label)
            proof (json/read-json (auth/attestation key public-key origin))
            status (get (post! "/register" {:code code :proof proof}) "status")]
        (when (= "registered" status)
          (g/assoc-in! [:keys label] (assoc-in key [:registration :user-handle] (get-in public-key ["user" "id"]))))
        status)
      (get options "status"))))

(defn register! [label]
  (cond
    (g/get :fake) (setup-helpers/seed-key! label)
    (and (devices-feature?) (g/get :broker))
    (let [code (integrity/nonce)
          result (daemon/admin-reply (g/get :broker) nil (json/write-json {:op "add-key" :code-hash (integrity/hash-edn code)}))]
      (when-not (and (= "issued" (:status result)) (= "registered" (register-device! label code label)))
        (throw (ex-info "Could not register fixture device" {}))))
    (devices-feature?) (g/assoc! :initial-device label)
    :else (g/assoc-in! [:keys label] (auth/create label))))

(defn- browser [redirects fills]
  {:navigate! (fn [pin _] {:origin (get @redirects pin pin)})
   :perform! (fn [{:keys [origin]} {:keys [action]} {:keys [username]}]
               (swap! fills conj {:action action :origin origin :username username}))})

(defn start! []
  (when-not (g/get :options)
    (let [working (Files/createTempDirectory "v-" (into-array FileAttribute
                                                   [(PosixFilePermissions/asFileAttribute
                                                      (PosixFilePermissions/fromString "rwx------"))]))
          working (.toRealPath working (make-array java.nio.file.LinkOption 0))
          clock (g/get :clock)
          real? (g/get :real-browser?)
          calls? (g/get :call-transport)
          vault (atom (g/get :vault))
          reads (atom {})
          redirects (atom {}) fills (atom []) seqno (atom 0)
          passphrase-file (.resolve working "terminal-passphrase")]
      (when-let [initial (g/get :initial-passphrase)] (terminal/set-passphrase! passphrase-file initial))
      (g/assoc! :passphrase-file passphrase-file :working working :redirects redirects :fills fills
                :reader-values vault :reader-counts reads
                :options (merge (g/get :limits) {:db-path (str (.resolve working "state.db"))
                          :clock #(deref clock) :approval-origin (g/get :origin)
                          :credentials (mapv :registration (vals (g/get :keys)))
                          :policy (g/get :policy)
                          :vault (fn
                                   ([ref] (get @vault ref))
                                   ([ref fields]
                                    (swap! reads update ref (fnil inc 0))
                                    (select-keys (get @vault ref) fields)))
                          :mac-key (byte-array 32)
                          :executor (if real? (browser-fixture/executor working) (browser redirects fills))
                          :issue-handle! #(str "s-" (swap! seqno inc))}
                         (when (g/get :initial-device)
                           {:enrollment {:code-hash (integrity/hash-edn DEVICE_FIXTURE_CODE) :expires Long/MAX_VALUE}})
                         (when calls? {:call-transport calls?})
                         (when-let [local (g/get :local-address)] {:local-address local})
                         (when (or real? calls?) {:socket-path (str (.resolve working "a.sock"))
                                      :client-port 0 :agent-user (System/getProperty "user.name")})))))
  (let [opts (g/get :options)]
    (if (:socket-path opts)
      (let [daemon (daemon/start! opts)] (g/assoc! :daemon daemon :broker (:broker daemon)))
      (g/assoc! :broker (broker/open! opts)))
    (when-let [label (g/get :initial-device)]
      (when-not (= "registered" (register-device! label DEVICE_FIXTURE_CODE label))
        (throw (ex-info "Could not register initial fixture device" {})))
      (g/dissoc! :initial-device))))

(defn stop! []
  (when-let [service (or (g/get :daemon) (g/get :broker))]
    (.close ^java.io.Closeable service)
    (g/dissoc! :daemon :broker)))

(defn restart! [] (stop!) (start!))

(defn clean! []
  (stop!)
  (when-let [^Path path (g/get :working)]
    (with-open [paths (Files/walk path (make-array java.nio.file.FileVisitOption 0))]
      (doseq [p (reverse (iterator-seq (.iterator paths)))] (Files/deleteIfExists p)))))

(defn- intent [table]
  (let [{:keys [action max] :as intent} (kv table)]
    [action (cond-> (dissoc intent :action) max (assoc :max (parse-long max)))]))

(defn- record-agent! [response]
  (g/update! :agent-history (fnil conj []) response)
  response)

(defn agent-call! [message]
  (let [response (if-let [socket-path (g/get-in [:options :socket-path])]
                   (into {} (map (fn [[k v]] [(keyword k) v])) (module/socket-call! socket-path message))
                   (api/agent (g/get :broker) (json/write-json message)))]
    (g/assoc! :agent (record-agent! response))
    response))

(defn request! [table]
  (let [[action params] (intent table)]
    (agent-call! {:op "request" :action action :params params})))

(defn request-through-tool! [table]
  (let [[action params] (intent table)
        args (into {"action" action} (map (fn [[k v]] [(name k) v])) params)
        result (with-redefs [config-api/resolved-slice (constantly (g/get :origin))
                             module/socket-call! (fn [_ request]
                                                   (json/read-json (json/write-json (agent-call! request))))]
                 ((:handler (module/request-tool {})) args))]
    (g/assoc! :tool-answer (json/read-json result))))

(defn tool-answer [table]
  (g/should= (kv table) (into {} (map (fn [[k v]] [(keyword k) v])) (g/get :tool-answer))))

(defn- run-command! [command at-terminal?]
  (let [b (g/get :broker)
        terminal! (fn [data]
                    (json/read-json (json/write-json (daemon/terminal-reply b (g/get :passphrase-file)
                                                                           (json/write-json data)))))
        ops {:terminal? #(and at-terminal? (g/get :terminal?))
             :read-passphrase! (fn [_] (char-array (g/get :typed)))
             :pending! #(terminal! {:op "pending" :id %})
             :approve! (fn [id secret] (get (terminal! {:op "approve" :id id :passphrase secret}) "status"))}]
    (g/assoc! :command-result (cli/terminal-command! ops (vec (rest (str/split command #" +")))))))

(defn run-at-terminal! [command] (run-command! command true))
(defn run-without-terminal! [command] (run-command! command false))

(defn wrong-passphrases! [n id]
  (type-passphrase! "fixture wrong guess")
  (dotimes [_ n] (run-at-terminal! (str "isaac-vault approve " id))))

(defn command-output [value]
  (g/should (str/includes? (str/join "\n" (g/get-in [:command-result :lines])) value)))

(defn client-call [origin method path proof]
  (let [headers {"Host" [(.getAuthority (java.net.URI. origin))] "Origin" [origin]}]
    (daemon/client-response (g/get :broker) (g/get :origin) method path headers (constantly proof))))

(defn open-page! [id origin]
  (g/assoc! :page (client-call origin "GET" (str "/approval/" id) nil)))

(defn open-path! [path]
  (g/assoc! :page (client-call (g/get :origin) "GET" path nil)))

(defn open-waiting-list! [] (open-path! "/"))

(defn end-approval! [id]
  (let [[_ _ body] (client-call (g/get :origin) "POST" (str "/end/" id) nil)]
    (g/assoc! :client (get (json/read-json body) "status"))))

(defn approve-for! [label id display-length]
  (let [origin (g/get :origin)
        choice (length/request-option display-length)
        [status _ body] (client-call origin "POST" (str "/challenge/" id) (json/write-json {:length choice}))
        result (if (= 200 status)
                 (let [challenge (get-in (json/read-json body) ["publicKey" "challenge"])
                       proof (auth/assertion (g/get-in [:keys label]) challenge origin)]
                   (last (client-call origin "POST" (str "/approve/" id)
                                      (json/write-json {:length choice :proof (json/read-json proof)}))))
                 body)]
    (g/assoc! :client (get (json/read-json result) "status"))))

(defn deny-from-page! [id]
  (let [origin (g/get :origin)
        path (str "/approval/" id)
        [status headers html] (client-call origin "GET" path nil)
        [_ _ script] (client-call origin "GET" "/approval.js" nil)]
    (when (= 200 status)
      (let [{:strs [method path proof] request-origin "origin"}
            (browser/-fixture-call! (browser-fixture/fixture (g/get :working))
                                    {:op "deny-from-page" :url (str origin path) :headers headers
                                     :html html :script script})
            client-headers {"Host" [(.getAuthority (java.net.URI. origin))]
                            "Origin" (when request-origin [request-origin])}]
        (g/assoc! :page-result
                  (daemon/client-response (g/get :broker) origin method path client-headers (constantly proof)))))))

(defn approve-from-page! [label id]
  (let [origin (g/get :origin)]
    (open-page! id origin)
    (let [[status _ html] (g/get :page)
          [_ page-id] (re-find #"data-request=\"(req-[0-9]+)\"" html)]
      (when (and (= 200 status) page-id)
        (let [[status _ body] (client-call origin "GET" (str "/challenge/" page-id) nil)]
          (when (= 200 status)
            (let [challenge (get-in (json/read-json body) ["publicKey" "challenge"])
                  proof (auth/assertion (g/get-in [:keys label]) challenge origin)]
              (g/assoc! :page-result (client-call origin "POST" (str "/approve/" page-id) proof)))))))))

(defn- vault-module-index []
  (let [manifest (edn/read-string (slurp "modules/isaac.vault/resources/isaac-manifest.edn"))]
    {(:id manifest) {:manifest manifest}}))

(defn- with-approval-client [f]
  (with-redefs [config-api/resolved-slice (constantly (g/get :origin))
                module/-http-call! (fn [origin method path proof]
                                     (let [[status _ body] (client-call origin method path proof)]
                                       [status (json/read-json body)]))]
    (f)))

(defn approval-source-pending! []
  (let [options {:_raw-args [] :config {:module-index (vault-module-index)}}]
    (g/assoc! :approval-source-output (with-approval-client #(with-out-str (cli-api/run :approvals options))))))

(defn- select-columns [{:keys [headers]} rows]
  (mapv #(select-keys % (map keyword headers)) rows))

(defn approval-source-offers [table]
  (let [expected (cond->> (records table)
                   (some #{"quiet"} (:headers table)) (mapv #(update % :quiet {"true" true "false" false})))
        entry (get (approvals/sources (vault-module-index)) "vault")
        requests (with-approval-client #(approvals/pending-from entry))]
    (g/should= expected (select-columns table requests))))

(defn approval-source-returns [table]
  (g/should= (apply str (for [{:keys [id summary]} (records table)] (str "vault  " id "  " summary "\n")))
             (g/get :approval-source-output)))

(defn page-status [expected] (g/should= expected (first (g/get :page))))
(defn page-contains [text] (g/should (str/includes? (last (g/get :page)) text)))
(defn page-not-contains [text] (g/should-not (str/includes? (last (g/get :page)) text)))
(defn page-headers [table]
  (doseq [{:keys [header value]} (records table)]
    (g/should= value (get (second (g/get :page)) header))))

(defn test-proof [label id change]
  (let [row (get @(:requests (g/get :broker)) id)
        key (or (g/get-in [:keys label]) (auth/create label))]
    (auth/assertion key (approval/challenge (merge (assoc row :length (:requested-length row)) (dissoc change :client-origin)))
                    (or (:client-origin change) (g/get :origin)))))

(defn- submit! [id proof]
  (g/assoc! :client (broker/approve! (g/get :broker) id proof)))

(defn- approve-changed! [label id change]
  (let [proof (test-proof label id change)]
    (g/assoc-in! [:proofs id] proof)
    (submit! id proof)))

(defn approve! [label id] (approve-changed! label id {}))

(defn approve-intent! [label id table]
  (let [[action params] (intent table)]
    (approve-changed! label id {:action action :params params})))

(defn approve-origin! [label id origin] (approve-changed! label id {:client-origin origin}))

(defn deny! [_label id] (g/assoc! :client (broker/deny! (g/get :broker) id)))

(defn replay! [id other-id] (submit! other-id (g/get-in [:proofs id])))

(defn approve-concurrently! [label id]
  (let [b (g/get :broker) proof (test-proof label id {})
        start (CountDownLatch. 1) ready (CountDownLatch. 2)
        worker (fn [] (.countDown ready) (.await start) (broker/approve! b id proof))]
    (with-open [pool (Executors/newFixedThreadPool 2)]
      (let [calls (mapv (fn [_] (.submit pool ^Callable worker)) (range 2))]
        (try
          (when-not (.await ready 3 TimeUnit/SECONDS) (throw (ex-info "approval workers not ready" {})))
          (finally (.countDown start)))
        (doseq [call calls] (.get call 3 TimeUnit/SECONDS))))))

(defn redirect! [source destination] (swap! (g/get :redirects) assoc source destination))
(defn pending! [] (g/assoc! :client (broker/pending (g/get :broker))))
(defn revoke! [id] (broker/revoke-grant! (g/get :broker) id))

(defn outside-row! [table]
  (let [{:keys [action site tier expires_at]} (first (records table))]
    (store/execute! (:conn (g/get :broker)) ["INSERT INTO grants VALUES (?,?,?,?,?,?)"
                                           "external" action site "active" (pr-str {:tier tier :expires-at expires_at}) nil])))

(defn edit-audit! [entry table]
  (let [conn (:conn (g/get :broker))
        event (nth (store/audit-events conn) (dec entry))]
    (store/execute! conn ["UPDATE audit SET body = ? WHERE seq = ?" (pr-str (merge event (kv table))) entry])))

(defn verify-audit! [] (g/assoc! :verification (store/verify-audit (:conn (g/get :broker)) nil)))

(defn agent-response [table]
  (let [expected (kv table)
        response (g/get :agent)]
    (if (contains? expected :code)
      ;; Response tables are text; call codes are integers and the response also carries its content type.
      (g/should= (update expected :code parse-long) (select-keys response (keys expected)))
      (g/should= expected response))))
(defn client-response [expected] (g/should= expected (g/get :client)))
(defn client-records [table] (g/should= (records table) (select-columns table (g/get :client))))
(defn status [id table]
  (let [expected (kv table)
        response (agent-call! {:op "status" :id id})]
    (g/should= expected (if (= {:status "approved"} expected)
                         (select-keys response [:status]) response))))
(defn not-leaked [s] (g/should-not (str/includes? (pr-str (g/get :agent-history)) s)))
(defn no-pending [] (g/should= [] (broker/pending (g/get :broker))))
(defn fills [table] (g/should= (records table) (mapv #(dissoc % :action) @(g/get :fills))))
(defn no-fills [] (g/should= [] @(g/get :fills)))
(defn checkouts [n] (g/should= n (count (filter #(= "checkout" (:action %)) @(g/get :fills)))))

(defn- events [] (store/audit-events (:conn (g/get :broker))))

(defn audit-entries [table]
  (doseq [expected (records table)]
    (g/should (some (fn [actual]
                      (= expected (into {} (map (fn [k] [k (str (get actual k))])) (keys expected))))
                    (events)))))

(defn audit-count [n pattern]
  (let [matches? (if (str/starts-with? pattern ":")
                   #(= pattern (str (:event %)))
                   #(str/includes? (pr-str %) pattern))]
    (g/should= n (count (filter matches? (events))))))

(defn audit-verification [table]
  (g/should= (kv table) (update-vals (g/get :verification) str)))
