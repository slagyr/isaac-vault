(ns isaac.vault.deployment
  (:require [clojure.string :as str]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.integrity :as integrity])
  (:import (java.net URI)))

(def BROKER "isaac-vault")
(def COLLECTOR "isaac-vault-witness")
(def CHECKER "isaac-vault-witness-check")

(defn paths [base]
  {:broker-home (str base "/broker") :token (str base "/broker/token") :config (str base "/broker/config.edn")
   :mac-key (str base "/broker/mac-key") :db (str base "/broker/vault.db") :socket-dir (str base "/socket")
   :socket (str base "/socket/agent.sock") :terminal-socket (str base "/socket/terminal.sock") :admin-socket (str base "/broker/admin.sock") :collector-home (str base "/witness")
   :pipe (str base "/checkpoints.pipe") :checkpoints (str base "/witness/checkpoints.jsonl")
   :broker-errors (str base "/broker.stderr") :witness-errors (str base "/witness.stderr")})

(defn layout [{:keys [agent-user approver-user broker-user witness-user]} base]
  (let [{:keys [broker-home token config mac-key db socket-dir collector-home checkpoints broker-errors witness-errors]}
        (paths base)
        private-file (fn [owner] {:owner owner :mode "0600"})
        private-dir (fn [owner] {:owner owner :mode "0700"})]
    {:users [{:name broker-user :home broker-home :shell "/usr/bin/false"}
             {:name witness-user :home collector-home :shell "/usr/bin/false"}]
     :directories (array-map base {:owner "root" :mode "0711"}
                             broker-home (assoc (private-dir broker-user) :acl [(str witness-user " allow search")])
                             socket-dir (assoc (private-dir broker-user) :acl (cond-> [(str agent-user " allow search")]
                                                   approver-user (conj (str approver-user " allow search"))))
                             collector-home (private-dir witness-user))
     :files {token (private-file broker-user) config (private-file broker-user) mac-key (private-file broker-user)
             db (assoc (private-file broker-user) :acl [(str witness-user " allow read")])
             checkpoints (assoc (private-file witness-user) :flags "uappnd")
             broker-errors (private-file broker-user) witness-errors (private-file witness-user)}
     :pipe (assoc (private-file "root") :acl [(str broker-user " allow write") (str witness-user " allow read")])}))

(defn broker-config [settings base code now]
  (let [{:keys [socket admin-socket terminal-socket db token mac-key]} (paths base)]
    (assoc (select-keys settings [:name :approval-origin :agent-user :approver-user :client-port :max-pending :per-action-per-minute :onepassword :policy :executor-factory :browser])
           :mac-key-file mac-key :token-file token :db-path db :socket-path socket
           :socket-agent-acl? true :admin-socket-path admin-socket :terminal-socket-path terminal-socket
           :terminal-approver-acl? true :credentials []
           :enrollment {:code-hash (integrity/hash-edn code) :expires (+ now enrollment/LIFETIME_MS)})))

(defn- job [label user args stderr working]
  {"Label" label "UserName" user "RunAtLoad" true "ProgramArguments" args "StandardErrorPath" stderr
   "Umask" "0077" "WorkingDirectory" working "HardResourceLimits" {"Core" 0}})

(defn jobs [{:keys [broker-user witness-user]} base launcher]
  (let [{:keys [broker-home config collector-home pipe checkpoints broker-errors witness-errors socket admin-socket terminal-socket]} (paths base)]
    [(assoc (job COLLECTOR witness-user (into launcher ["witness" "collect" pipe checkpoints])
                 witness-errors collector-home) "KeepAlive" true)
     (assoc (job BROKER broker-user
                 (into ["/bin/sh" "-c"
                        "fifo=$1; /bin/rm -f -- \"$2\" \"$3\" \"$4\" || exit 1; shift 4; exec \"$@\" > \"$fifo\""
                        "vault" pipe socket admin-socket terminal-socket]
                       (concat launcher ["serve" config])) broker-errors broker-home) "KeepAlive" true)
     (assoc (job CHECKER witness-user (into launcher ["witness" "check" base]) witness-errors collector-home)
            "StartInterval" 60 "StandardOutPath" "/dev/null")]))

(defn- target-port [target]
  (when (string? target)
    (some-> (re-find #":([0-9]+)(?:[/?#]|$)" target) second parse-long)))

(defn- separate-targets? [state port]
  (and (not-any? #(= port (target-port (get % "TCPForward"))) (vals (get state "TCP")))
       (not-any? #(= port (target-port (get % "Proxy")))
                 (mapcat #(vals (get % "Handlers")) (vals (get state "Web"))))))

(defn tailnet-only? [state origin loopback-port]
  (let [uri (URI. origin)
        authority (.getAuthority uri)
        port (str (.getPort uri))
        expected (str "http://127.0.0.1:" loopback-port)
        matching-port? (fn [s] (= (.getPort uri) (target-port s)))
        overlays (concat (vals (get state "Foreground")) (vals (get state "Services")))
        funnel-safe? (fn [config]
                       (or (not (contains? config "AllowFunnel"))
                           (let [funnel (get config "AllowFunnel")]
                             (and (map? funnel) (every? boolean? (vals funnel))
                                  (not-any? (fn [[k v]] (and (matching-port? k) v)) funnel)))))]
    (and (map? state)
         (= {"HTTPS" true} (get-in state ["TCP" port]))
         (= [authority] (filterv matching-port? (keys (get state "Web"))))
         (= {"/" {"Proxy" expected}} (get-in state ["Web" authority "Handlers"]))
         (funnel-safe? state)
         (separate-targets? (update state "Web" dissoc authority) loopback-port)
         (every? #(and (map? %) (not (contains? (get % "TCP") port))
                       (not-any? matching-port? (keys (get % "Web")))
                       (funnel-safe? %) (separate-targets? % loopback-port)) overlays))))

(defn- xml-escape [s]
  (str/escape s {\< "&lt;" \> "&gt;" \& "&amp;" \" "&quot;" \' "&apos;"}))

(defn- xml [v]
  (cond
    (map? v) (str "<dict>" (apply str (for [[k value] (sort-by key v)] (str "<key>" (xml-escape k) "</key>" (xml value))))
                  "</dict>")
    (sequential? v) (str "<array>" (apply str (map xml v)) "</array>")
    (string? v) (str "<string>" (xml-escape v) "</string>")
    (integer? v) (str "<integer>" v "</integer>")
    (boolean? v) (if v "<true/>" "<false/>")
    :else (throw (ex-info "invalid launchd property" {}))))

(defn plist [job]
  (str "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
       "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
       "<plist version=\"1.0\">" (xml job) "</plist>\n"))
