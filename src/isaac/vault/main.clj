(ns isaac.vault.main
  (:require [isaac.vault.config :as config]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store])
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

(defn- usage! []
  (binding [*out* *err*]
    (println "Usage: vault serve CONFIG | vault verify-audit CONFIG [SEQUENCE DIGEST]"))
  2)

(defn -main [& argv]
  (let [[command file sequence digest] argv
        code (try
               (case command
                 "serve" (if (= 2 (count argv)) (do (serve! file) 0) (usage!))
                 "verify-audit" (if (#{2 4} (count argv)) (verify! file sequence digest) (usage!))
                 (usage!))
               (catch Exception _
                 (binding [*out* *err*] (println "vault operation failed")) 1))]
    (System/exit code)))
