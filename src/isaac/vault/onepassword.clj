(ns isaac.vault.onepassword
  (:require [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (java.lang ProcessBuilder$Redirect)
           (java.nio.file Files Path)
           (java.util.concurrent Callable Executors TimeUnit)))

(def FIELDS #{:username :password :one-time-code :card-number :expiration :cvv})
(def TIMEOUT_SECONDS 20)

(defn- failure [] (ex-info "vault read failed" {}))

(defn- code-reference [ref]
  (when (string? ref)
    (when-let [[_ base] (re-matches #"(op://[^?\r\n]+)(?:\?attribute=otp)?" ref)]
      (str base "?attribute=otp"))))

(defn- resolve-fields! [resolve! fields]
  (try
    (let [secrets (resolve! fields)]
      (if (and (map? secrets) (= (set (keys fields)) (set (keys secrets)))
               (every? #(and (string? %) (not-empty %)) (vals secrets))
               (or (not (contains? secrets :one-time-code))
                   (re-matches #"[0-9]+" (:one-time-code secrets))))
        secrets (throw (failure))))
    (catch Exception _ (throw (failure)))))

(defn vault
  "Only configured aliases can be read. An optional key set selects the fields for this fill stage."
  [references resolve!]
  (when-not (and (map? references)
                 (every? (fn [[alias fields]]
                           (and (string? alias) (not-empty alias) (map? fields) (seq fields)
                                (every? FIELDS (keys fields))
                                (every? #(and (string? %) (re-matches #"op://[^\r\n]+" %)) (vals fields))
                                (or (not (contains? fields :one-time-code))
                                    (code-reference (:one-time-code fields)))))
                         references))
    (throw (ex-info "invalid vault references" {})))
  (let [references (update-vals references #(cond-> % (:one-time-code %) (update :one-time-code code-reference)))]
    (fn read-secret!
      ([ref] (when-let [fields (get references ref)] (read-secret! ref (keys fields))))
      ([ref requested]
       (let [fields (select-keys (get references ref) requested)]
         (when-not (and (seq fields) (= (set requested) (set (keys fields)))) (throw (failure)))
         (resolve-fields! resolve! fields))))))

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
