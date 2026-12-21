(ns isaac.vault.onepassword
  (:require [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (java.lang ProcessBuilder$Redirect)
           (java.nio.file Files Path)
           (java.util.concurrent Callable Executors TimeUnit)))

(def FIELDS #{:username :password :card-number :expiration :cvv})
(def TIMEOUT_SECONDS 20)

(defn- failure [] (ex-info "vault read failed" {}))

(defn vault
  "Only broker-configured aliases can be read. Field refs and values never enter an agent response."
  [references resolve!]
  (when-not (and (map? references)
                 (every? (fn [[alias fields]]
                           (and (string? alias) (not-empty alias) (map? fields) (seq fields)
                                (every? FIELDS (keys fields))
                                (every? #(and (string? %) (re-matches #"op://[^\r\n]+" %)) (vals fields))))
                         references))
    (throw (ex-info "invalid vault references" {})))
  (fn [ref]
    (when-let [fields (get references ref)]
      (try
        (let [secrets (resolve! fields)]
          (if (and (map? secrets) (= (set (keys fields)) (set (keys secrets)))
                   (every? #(and (string? %) (not-empty %)) (vals secrets)))
            secrets (throw (failure))))
        (catch Exception _ (throw (failure)))))))

(defn- absolute-path [value]
  (let [p (Path/of ^String value (make-array String 0))]
    (when-not (.isAbsolute p) (throw (ex-info "absolute adapter path required" {})))
    p))

(defn- invoke! [node script authorization fields]
  (let [builder (doto (ProcessBuilder. (into-array String [node script]))
                  (.redirectError ProcessBuilder$Redirect/DISCARD))
        _ (.clear (.environment builder))
        process (.start builder)]
    (with-open [pool (Executors/newVirtualThreadPerTaskExecutor)]
      (try
        (let [response (.submit pool ^Callable
                                (fn []
                                  (with-open [out (.getOutputStream process)]
                                    (.write out (integrity/utf8 (json/write-json {:auth authorization :fields fields}))))
                                  (with-open [in (.getInputStream process)] (json/read-utf8 in))))]
          (when-not (and (.waitFor process TIMEOUT_SECONDS TimeUnit/SECONDS) (zero? (.exitValue process)))
            (throw (failure)))
          (let [payload (json/read-json (.get response 1 TimeUnit/SECONDS))]
            (into {} (map (fn [field] [field (get payload (name field))])) (keys fields))))
        (finally (.destroyForcibly process))))))

(defn sdk-resolver
  "Resolver using the pinned official SDK sidecar. read-token! runs inside the broker; the token
   crosses only an anonymous stdin pipe, never argv, environment, logs, or a temporary file."
  [{:keys [node-path script-path]} read-token!]
  (let [node (absolute-path node-path) script (absolute-path script-path)]
    (when-not (and (Files/isExecutable node) (Files/isReadable script) (fn? read-token!))
      (throw (ex-info "invalid SDK adapter configuration" {})))
    (fn [fields]
      (let [authorization (read-token!)]
        (when-not (and (string? authorization) (not-empty authorization)) (throw (failure)))
        (invoke! (str node) (str script) authorization fields)))))
