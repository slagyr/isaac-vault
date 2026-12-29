(ns isaac.vault.features.setup-helpers
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [gherclj.core :as g]
            [isaac.vault.api :as api]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.deployment :as deploy]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.leak-scan :as scan]
            [isaac.vault.main :as cli]
            [isaac.vault.setup :as setup]
            [isaac.vault.store :as store]
            [isaac.vault.witness :as witness])
  (:import (java.io StringReader)
           (java.net URI)
           (java.time Instant)))

(def BASE "/test/installation")
(def PATHS (deploy/paths BASE))

(defn fake-host! [user]
  (g/assoc! :fake {:agent user :files {} :users {} :jobs {} :terminal? true :terminal-lines []}))

(defn settings! [{:keys [headers rows]}]
  (let [settings (into {} (map (fn [[k v]] [(keyword k) v])) (cons headers rows))]
    (g/update! :settings merge settings)))

(defn typed! [token] (g/assoc-in! [:fake :typed] token))
(defn piped! [value]
  (g/assoc! :terminal? false :typed value)
  (when (g/get :fake) (g/update! :fake assoc :terminal? false :pipe-input value)))

(defn copies! [{:keys [rows]}]
  (doseq [[place owner] rows]
    (if-let [[_ var] (re-matches #"env (\S+) of \S+" place)]
      (g/assoc-in! [:fake :env var] (g/get-in [:fake :typed]))
      (g/assoc-in! [:fake :files place] {:owner owner :mode "0600" :content (g/get-in [:fake :typed])}))))

(defn- readable-files [user]
  (filter (fn [[_ {:keys [owner mode]}]] (or (= user owner) (= "0644" mode)))
          (g/get-in [:fake :files])))

(defn- reachable! [{:keys [agent-user]} token]
  (let [env-lines (map (fn [[k v]] (str k "=" v)) (g/get-in [:fake :env]))]
    (into (scan/environment-hits token "" env-lines)
          (keep (fn [[p f]] (when (str/includes? (:content f "") token) p))) (readable-files agent-user))))

(defn- start-ceremony! [origin bootstrap]
  (let [clock (atom (Instant/now))]
    (g/assoc! :setup-clock clock :setup-broker
              (broker/open! {:db-path ":memory:" :approval-origin origin :credentials []
                             :clock #(deref clock) :enrollment bootstrap :mac-key (byte-array 32)
                             :policy {["login" "orchard"] {:tier :per-use :ref "fruit" :pin "https://orchard.example"}}
                             :vault {"fruit" {:username "stella"}}
                             :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}}))))

(defn advance-seconds! [n] (swap! (g/get :setup-clock) #(.plusSeconds ^Instant % n)))

(defn cleanup! [] (when-let [b (g/get :setup-broker)] (.close b)))

(defn- install! [{:keys [approval-origin] :as settings} code]
  (let [{:keys [files users]} (deploy/layout settings BASE)
        config (deploy/broker-config settings BASE code (System/currentTimeMillis))]
    (doseq [{:keys [name shell]} users] (g/assoc-in! [:fake :users name] {:shell shell}))
    (doseq [job (deploy/jobs settings BASE ["/test/vault"])] (g/assoc-in! [:fake :jobs (get job "Label")] job))
    (g/assoc-in! [:fake :files (:checkpoints PATHS)] (get files (:checkpoints PATHS)))
    (start-ceremony! approval-origin (:enrollment config))))

(defn run-as! [user]
  (g/assoc! :before-host (g/get :fake))
  (let [host {:root? #(= user "root") :terminal? #(g/get-in [:fake :terminal?])
              :read-token! #(g/get-in [:fake :typed]) :preflight! (constantly nil)
              :write-token! (fn [settings token]
                              (let [p (:token PATHS) mode (get-in (deploy/layout settings BASE) [:files p])]
                                (g/assoc-in! [:fake :files p] (assoc mode :content token))))
              :reachable-token! reachable! :install! install!
              :terminal-line! #(g/update-in! [:fake :terminal-lines] conj %)}]
    (g/assoc! :setup-result (setup/setup! host #(assoc (g/get :settings) :agent-user (g/get-in [:fake :agent]))))))

(defn run-root! [] (run-as! "root"))
(defn exit [n] (g/should= n (g/get-in [:setup-result :exit])))
(defn- output [] (str/join "\n" (g/get-in [:setup-result :lines])))
(defn output-contains [s] (g/should (str/includes? (output) s)))
(defn output-rows [table] (doseq [[s] (cons (:headers table) (:rows table))] (output-contains s)))
(defn output-excludes [s] (g/should-not (str/includes? (output) s)))
(defn unchanged [] (g/should= (g/get :before-host) (g/get :fake)))
(defn no-shell [user] (g/should= "/usr/bin/false" (g/get-in [:fake :users user :shell])))

(defn job-properties [name {:keys [headers rows]}]
  (doseq [[k v] (cons headers rows)]
    (g/should= (if (#{"true" "false"} v) (edn/read-string v) v)
               (get (g/get-in [:fake :jobs name]) k))))

(defn no-job-env [secret]
  (let [job (g/get-in [:fake :jobs deploy/BROKER])]
    (g/should job)
    (g/should-not (str/includes? (pr-str job) secret))))

(defn file-properties [name {:keys [headers rows]}]
  (let [file (g/get-in [:fake :files (str (:broker-home PATHS) "/" name)])]
    (doseq [[k v] (cons headers rows)]
      (let [attr (get file (keyword k))] (g/should= v (if (= "mode" k) (subs attr 1) attr))))))

(defn no-readable-copy [user token]
  (g/should-not (some #(str/includes? (:content (val %) "") token) (readable-files user))))

(defn collected-as [user]
  (let [broker-args (g/get-in [:fake :jobs deploy/BROKER "ProgramArguments"])
        witness-job (g/get-in [:fake :jobs deploy/COLLECTOR])
        journal (g/get-in [:fake :files (:checkpoints PATHS)])]
    (g/should (some #{(:pipe PATHS)} broker-args))
    (g/should= ["witness" "collect" (:pipe PATHS) (:checkpoints PATHS)] (vec (take-last 4 (get witness-job "ProgramArguments"))))
    (g/should= user (get witness-job "UserName"))
    (g/should= user (:owner journal))
    (g/should= "uappnd" (:flags journal))))

(defn- checkpoint [n] {:seq n :digest (integrity/hash-edn n)})

(defn collected! [lo hi]
  (let [records (map #(json/write-json (assoc (checkpoint %) :event "audit/checkpoint")) (range lo (inc hi)))
        observed (atom [])]
    (witness/collect! (StringReader. (str (str/join "\n" records) "\n")) #(swap! observed conj %))
    (g/assoc! :observations @observed)))

(defn audit-at! [seqno] (g/assoc! :audit (mapv checkpoint (range 1 (inc seqno)))))

(defn check-witness! []
  (g/assoc! :witness-result (witness/check! (g/get :observations) (g/get :audit)
                                          #(g/update! :witness-log (fnil conj []) %))))

(defn witness-verdict [{:keys [headers rows]}]
  (doseq [[k v] (cons headers rows)] (g/should= (edn/read-string v) (g/get-in [:witness-result (keyword k)]))))

(defn witness-log [{:keys [headers rows]}]
  (doseq [row rows :let [k (map keyword headers) expected (zipmap k (map edn/read-string row))]]
    (g/should (some #(= expected (select-keys % k)) (g/get :witness-log)))))

(defn- printed-code []
  (some->> (peek (g/get-in [:fake :terminal-lines]))
           (re-matches #"One-time passkey registration code: ([A-Za-z0-9_-]+)") second))

(defn with-code! []
  (run-root!)
  (g/assoc! :printed-code (printed-code)))

(defn- client-call [method path payload]
  (let [origin (g/get-in [:settings :approval-origin])
        headers {"Host" [(.getAuthority (URI. origin))] "Origin" [origin]}
        [_ _ body] (daemon/client-response (g/get :setup-broker) origin method path headers
                                          #(json/write-json payload))]
    (json/read-json body)))

(defn- register-request! [label code]
  (let [options (client-call "POST" "/register/options" {:code code :label label})]
    (if-let [public-key (get options "publicKey")]
      (let [key (auth/create label)
            proof (auth/attestation key public-key (g/get-in [:settings :approval-origin]))
            response (client-call "POST" "/register" {:code code :proof (json/read-json proof)})
            status (get response "status")]
        (when (= "registered" status)
          (g/assoc-in! [:setup-keys label] (assoc-in key [:registration :user-handle] (get-in public-key ["user" "id"]))))
        status)
      (get options "status"))))

(defn register-code! [label] (g/assoc! :registration (register-request! label (g/get :printed-code))))
(defn registration [expected] (g/should= expected (g/get :registration)))

(defn- admin-call [op]
  (daemon/admin-reply (g/get :setup-broker) nil (json/write-json op)))

(defn add-key! [user]
  (let [prior (count (g/get-in [:fake :terminal-lines]))
        result (cli/admin-command! {:root? #(= "root" user) :terminal? #(g/get-in [:fake :terminal?])
                                       :terminal-line! #(g/update-in! [:fake :terminal-lines] conj %)
                                       :issue-code! #(get (admin-call {:op "add-key" :code-hash %}) :status)} ["add-key"])]
    (g/assoc! :command-result result :printed-code (when (< prior (count (g/get-in [:fake :terminal-lines])))
                                                     (printed-code)))))

(defn seed-key! [label]
  (if (g/get :setup-broker)
    (do (add-key! "root")
        (register-code! label))
    (do (start-ceremony! (g/get-in [:settings :approval-origin])
                         {:code-hash (integrity/hash-edn "seed-code") :expires Long/MAX_VALUE})
        (g/assoc! :registration (register-request! label "seed-code")))))

(defn not-registered [label]
  (g/should-not (some #(= label (:label %)) (store/active-keys (:conn (g/get :setup-broker))))))

(defn revoke! [id]
  (let [result (cli/admin-command! {:root? (constantly true) :terminal? (constantly true)
                                       :revoke! #(:ok (admin-call {:op "revoke-key" :id %}))} ["revoke-key" id])]
    (g/assoc! :command-result result)))

(defn command-exit [n] (g/should= n (g/get-in [:command-result :exit])))

(defn can-approve [label]
  (let [intent (api/agent (g/get :setup-broker) (json/write-json {:op "request" :action "login" :params {:site "orchard"}}))
        id (:id intent)
        options (client-call "GET" (str "/challenge/" id) nil)
        proof (auth/assertion (g/get-in [:setup-keys label]) (get-in options ["publicKey" "challenge"])
                              (g/get-in [:settings :approval-origin]))]
    (g/should= "approved" (get (client-call "POST" (str "/approve/" id) (json/read-json proof)) "status"))))
