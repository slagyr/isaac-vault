(ns isaac.vault.main
  (:require [clojure.java.io :as io]
            [isaac.vault.admin :as admin]
            [isaac.vault.browser :as browser]
            [isaac.vault.config :as config]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.deployment :as deployment]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.macos :as macos]
            [isaac.vault.store :as store]
            [isaac.vault.terminal :as terminal]
            [isaac.vault.witness :as witness])
  (:import (java.net StandardProtocolFamily UnixDomainSocketAddress)
           (java.nio.channels Channels SocketChannel))
  (:gen-class))

(defn- emit! [value]
  (let [line (json/write-json value)]
    (locking System/out
      (.println System/out line)
      (when (.checkError System/out) (throw (ex-info "output unavailable" {}))))))

(defn- serve! [file]
  (let [lifetime (promise)
        service (daemon/start! (assoc (config/load! file) :witness! #(emit! (assoc % :event "audit/checkpoint"))))]
    (.addShutdownHook (Runtime/getRuntime)
                      (Thread. (fn [] (try (.close service) (finally (deliver lifetime nil))))))
    @lifetime))

(defn- verify! [file sequence digest]
  (let [cfg (config/read-config! file)
        seqno (when sequence (parse-long sequence))]
    (when (or (and sequence (not (and seqno (pos? seqno) (re-matches #"[A-Za-z0-9_-]{43}" (or digest "")))))
              (and digest (not sequence)))
      (throw (ex-info "invalid checkpoint" {})))
    (with-open [conn (store/open-audit! (:db-path cfg))]
      (let [verdict (store/verify-audit conn (when seqno {:seq seqno :digest digest}))]
        (emit! verdict)
        (if (:ok verdict) 0 1)))))

(defn- report! [{:keys [exit lines]}]
  (binding [*out* *err*] (doseq [line lines] (println line)))
  exit)

(defn- socket-call! [socket payload]
  (with-open [client (SocketChannel/open StandardProtocolFamily/UNIX)]
    (.connect client (UnixDomainSocketAddress/of ^String socket))
    (.write (Channels/newOutputStream client) (integrity/utf8 (str (json/write-json payload) "\n")))
    (json/read-json (json/read-utf8 (Channels/newInputStream client)))))

(defn- revoke! [id]
  (true? (get (socket-call! (:admin-socket (deployment/paths macos/BASE)) {:op "revoke-key" :id id}) "ok")))

(defn admin-command! [ops [command id :as argv]]
  (case command
    "add-key" (if (= 1 (count argv)) (admin/add-key! ops)
                  {:exit 1 :lines ["Usage: isaac-vault add-key"]})
    "revoke-key" (if (= 2 (count argv)) (admin/revoke-key! ops id)
                     {:exit 1 :lines ["Usage: isaac-vault revoke-key ID"]})))

(defn terminal-command! [ops [command id :as argv]]
  (try
    (case command
      "approve" (if (= 2 (count argv)) (terminal/approve-command! ops id)
                    {:exit 1 :lines ["Usage: isaac-vault approve ID"]})
      "set-passphrase" (if (= 1 (count argv)) (terminal/set-command! ops)
                            {:exit 1 :lines ["Usage: isaac-vault set-passphrase"]}))
    (catch Exception _ {:exit 1 :lines ["vault operation failed"]})))

(defn- terminal-ops []
  (let [tty (delay (macos/terminal))
        {:keys [admin-socket terminal-socket]} (deployment/paths macos/BASE)]
    {:root? macos/root? :terminal? #(boolean @tty)
     :terminal-line! #(doto (.writer ^java.io.Console @tty) (.println ^String %) .flush)
     :revoke! revoke!
     :issue-code! #(get (socket-call! admin-socket {:op "add-key" :code-hash %}) "status")
     :read-passphrase! #(.readPassword ^java.io.Console @tty ^String % (object-array 0))
     :pending! #(socket-call! terminal-socket {:op "pending" :id %})
     :approve! (fn [id secret]
                 (get (socket-call! terminal-socket {:op "approve" :id id :passphrase secret}) "status"))
     :set-passphrase! #(true? (get (socket-call! admin-socket {:op "set-passphrase" :passphrase %}) "ok"))}))

(defn- stderr! [data] (.println System/err (json/write-json data)))

(defn- witness! [[action arg journal]]
  (case action
    "collect" (do (with-open [in (io/reader arg :encoding "UTF-8")] (witness/collect-file! in journal)) 0)
    "check" (let [{:keys [db checkpoints]} (deployment/paths (or arg macos/BASE))
                   verdict (try (witness/check-files! db checkpoints
                                  #(stderr! (assoc % :event (subs (str (:event %)) 1))))
                                (catch Exception _ {:ok false :unavailable true}))]
               (when (or (:mismatch verdict) (:unavailable verdict))
                 (stderr! {:level :warn :event "witness/verification-failed"}))
               (emit! verdict)
               (if (:ok verdict) 0 1))))

(defn- usage! []
  (binding [*out* *err*]
    (println "Usage: isaac-vault setup CONFIG | serve CONFIG | add-key | revoke-key ID | approve ID | set-passphrase | witness check [BASE] | verify-audit CONFIG [SEQUENCE DIGEST]"))
  2)

(defn -main [& argv]
  (let [[command file sequence digest] argv
        code (try
               (case command
                 "setup" (if (= 2 (count argv)) (report! (macos/real-setup! file)) (usage!))
                 ("add-key" "revoke-key") (report! (admin-command! (terminal-ops) argv))
                 ("approve" "set-passphrase") (report! (terminal-command! (terminal-ops) argv))
                 "serve" (if (= 2 (count argv)) (do (serve! file) 0) (usage!))
                 "verify-audit" (if (#{2 4} (count argv)) (verify! file sequence digest) (usage!))
                 "witness" (if (or (and (= "check" file) (#{2 3} (count argv)))
                                   (and (= "collect" file) (= 4 (count argv)))) (witness! (rest argv)) (usage!))
                 (usage!))
               (catch Exception e
                 (binding [*out* *err*]
                   (println (if (= ::browser/legacy-site-selectors (:reason (ex-data e)))
                              browser/LEGACY_SITE_MESSAGE "vault operation failed")))
                 1))]
    (System/exit code)))
