(ns isaac.vault.features.setup-helpers
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [gherclj.core :as g]
            [isaac.vault.admin :as admin]
            [isaac.vault.api :as api]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.deployment :as deploy]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.leak-scan :as scan]
            [isaac.vault.setup :as setup]
            [isaac.vault.store :as store]
            [isaac.vault.witness :as witness])
  (:import (java.io StringReader)))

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
  (g/assoc! :setup-broker
            (broker/open! {:db-path ":memory:" :approval-origin origin :credentials []
                           :enrollment bootstrap :policy {} :mac-key (byte-array 32)
                           :vault (constantly nil) :executor {:navigate! identity :perform! identity}})))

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

(defn with-code! []
  (run-root!)
  (let [[_ code] (some #(re-matches #"One-time passkey registration code: ([A-Za-z0-9_-]+)" %)
                      (g/get-in [:fake :terminal-lines]))]
    (g/assoc! :printed-code code)))

(defn- register-request! [label code]
  (let [b (g/get :setup-broker)
        [_ options] (api/registration b "POST" "/register/options" (json/write-json {:code code :label label}))]
    (if-let [public-key (get options "publicKey")]
      (let [proof (auth/attestation (auth/create label) public-key (g/get-in [:settings :approval-origin]))
            [_ response] (api/registration b "POST" "/register" (json/write-json {:code code :proof (json/read-json proof)}))]
        (:status response))
      (:status options))))

(defn register-code! [label] (g/assoc! :registration (register-request! label (g/get :printed-code))))
(defn registration [expected] (g/should= expected (g/get :registration)))

(defn seed-key! [label]
  (start-ceremony! (g/get-in [:settings :approval-origin])
                   {:code-hash (integrity/hash-edn "seed-code") :expires Long/MAX_VALUE})
  (g/assoc! :registration (register-request! label "seed-code")))

(defn- active-labels [] (map :label (store/active-keys (:conn (g/get :setup-broker)))))
(defn registered [label] (g/should (some #{label} (active-labels))))
(defn not-registered [label] (g/should-not (some #{label} (active-labels))))

(defn revoke! [id]
  (let [b (g/get :setup-broker)]
    (g/assoc! :command-result (admin/revoke-key! {:root? (constantly true) :terminal? (constantly true)
                                                 :revoke! #(enrollment/revoke! (:conn b) %)} id))))

(defn command-exit [n] (g/should= n (g/get-in [:command-result :exit])))
