(ns isaac.vault.onepassword
  (:require
    [isaac.vault.integrity :as integrity]
    [isaac.vault.json :as json]
    [isaac.vault.request :as request])
  (:import (java.lang ProcessBuilder$Redirect)
           (java.nio.file Files Path)
           (java.util.concurrent Callable Executors TimeUnit TimeoutException)))

(def FIELDS #{:key :username :password :one-time-code :card-number :expiration :cvv})
(def CATEGORIES #{"timeout" "refused" "rate-limited" "network" "not-found" "no-value" "adapter-failed" "other"})
(def RETRYABLE #{"timeout" "network" "rate-limited" "other"})
(def TIMEOUT_MS 20000)
(def RETRY_PAUSE_MS 200)
(def READ_ANSWER "the vault could not read that value; try again")

(defn- failure [failures] (ex-info "vault read failed" {:failures failures}))

(defn- code-reference [ref]
  (when (string? ref)
    (when-let [[_ base] (re-matches #"(op://[^?\r\n]+)(?:\?attribute=otp)?" ref)]
      (str base "?attribute=otp"))))

(defn- fixed-category [category] (or (CATEGORIES category) "other"))

(defn- checked-value [field value]
  (if (and (string? value) (<= 1 (count value) 4096)
           (or (not= field :one-time-code) (re-matches #"[0-9]+" value)))
    {:value value}
    {:category "no-value"}))

(defn- failed-fields [fields category]
  (zipmap fields (repeat {:category category})))

(defn- exception-results [fields e]
  ;; Use only requested fields and fixed categories. Never hold on to e or its cause.
  (into {} (map (fn [field] [field {:category (fixed-category (get-in (ex-data e) [:failures field]))}])) fields))

(defn- resolve-fields! [resolve! references requested budget]
  (let [fields (select-keys references requested)]
    (if-not (= (set requested) (set (keys fields)))
      (failed-fields requested "not-found")
      (try
        (let [results (resolve! fields budget)]
          (into {} (map (fn [field]
                         (let [{:keys [category value] :as result} (get results field)]
                           [field (if (contains? result :category)
                                    {:category (fixed-category category)}
                                    (checked-value field value))]))) (keys fields)))
        (catch InterruptedException e (throw e))
        (catch Exception e (exception-results (keys fields) e))))))

(defn- values! [outcomes]
  (let [failures (into {} (keep (fn [[f r]] (when-let [category (:category r)] [f category]))) outcomes)]
    (if (seq failures) (throw (failure failures))
        (update-vals outcomes :value))))

(defn vault
  "Only configured aliases can be read. The resolver takes fields and a millisecond budget,
   and returns a value or category for each field. Keep references behind the reader."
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
  (let [references (update-vals references #(cond-> % (:one-time-code %) (update :one-time-code code-reference)))
        default-fields (fn [ref] (or (seq (remove #{:key} (keys (get references ref)))) [:unknown]))
        attempt! (fn [ref requested budget]
                   (resolve-fields! resolve! (get references ref) (or requested (default-fields ref)) budget))]
    (with-meta
      (fn read-secret!
        ([ref] (when (contains? references ref) (read-secret! ref nil)))
        ([ref requested] (values! (attempt! ref requested TIMEOUT_MS))))
      {::attempt! attempt! ::default-fields default-fields})))

(defn default-fields [vault ref]
  (when-let [fields (::default-fields (meta vault))] (fields ref)))

(defn- absolute-path [value]
  (let [p (Path/of ^String value (make-array String 0))]
    (when-not (.isAbsolute p) (throw (ex-info "absolute adapter path required" {})))
    p))

(defn- pipe-result [payload field]
  (let [reply (get payload (name field))]
    (cond
      (not (map? reply)) {:category "adapter-failed"}
      (contains? reply "category") {:category (fixed-category (get reply "category"))}
      (= #{"value"} (set (keys reply))) {:value (get reply "value")}
      :else {:category "adapter-failed"})))

(defn- invoke! [node script authorization fields budget]
  (let [deadline (+ (System/nanoTime) (* 1000000 (min budget TIMEOUT_MS)))
        remaining #(- deadline (System/nanoTime))
        builder (doto (ProcessBuilder. (into-array String [node script]))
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
          (when-not (.waitFor process (remaining) TimeUnit/NANOSECONDS) (throw (TimeoutException.)))
          (when-not (zero? (.exitValue process)) (throw (ex-info "adapter failed" {})))
          (let [payload (json/read-json (.get response (remaining) TimeUnit/NANOSECONDS))]
            (into {} (map (fn [field] [field (pipe-result payload field)])) (keys fields))))
        (finally (.destroyForcibly process))))))

(defn sdk-resolver
  "Resolver using the pinned official SDK sidecar. read-token! runs inside the broker; the token
   crosses only an anonymous stdin pipe, never argv, environment, logs, or a temporary file."
  [{:keys [node-path script-path]} read-token!]
  (let [node (absolute-path node-path) script (absolute-path script-path)]
    (when-not (and (Files/isExecutable node) (Files/isReadable script) (fn? read-token!))
      (throw (ex-info "invalid SDK adapter configuration" {})))
    (fn [fields budget]
      (try
        (let [authorization (read-token!)]
          (if (and (string? authorization) (not-empty authorization))
            (invoke! (str node) (str script) authorization fields budget)
            (failed-fields (keys fields) "adapter-failed")))
        (catch TimeoutException _ (failed-fields (keys fields) "timeout"))
        (catch InterruptedException e (throw e))
        (catch Exception _ (failed-fields (keys fields) "adapter-failed"))))))

(defn- custom-attempt! [vault ref requested]
  (try
    (let [values (if requested (vault ref requested) (vault ref))
          fields (or requested (seq (filter (disj FIELDS :key) (keys values))) [:unknown])]
      (into {} (map (fn [field] [field (checked-value field (get values field))])) fields))
    (catch InterruptedException e (throw e))
    (catch Exception e (exception-results (or requested [:unknown]) e))))

(defn- log-failures! [clock id attempt outcomes]
  (when (request/id? id)
    (doseq [[field {:keys [category]}] outcomes :when category]
      (.println System/err
                (json/write-json {:event "onepassword/read-failed" :time (str (clock)) :request-id id
                                  :field (name (if (FIELDS field) field :unknown)) :attempt attempt
                                  :category (fixed-category category)})))))

(defn read!
  "One broker-authorized read, optionally re-resolving its transient failures once.
   Only broker metadata and fixed categories reach the operator log."
  [vault ref requested {:keys [id clock remaining]}]
  (let [budget (remaining)]
    (when (pos? budget)
      (let [attempt! (fn [fields time attempt]
                       (let [outcomes (if-let [timed! (::attempt! (meta vault))]
                                        (timed! ref fields time)
                                        (custom-attempt! vault ref fields))]
                         (log-failures! clock id attempt outcomes)
                         outcomes))
            first-result (attempt! requested budget 1)
            retry-fields (into #{} (keep (fn [[field {:keys [category]}]] (when (RETRYABLE category) field)))
                               first-result)
            second-result (when (and (seq retry-fields) (> (remaining) RETRY_PAUSE_MS))
                            (Thread/sleep RETRY_PAUSE_MS)
                            (let [time (remaining)]
                              (when (pos? time)
                                (attempt! (when-not (retry-fields :unknown) retry-fields) time 2))))]
        (when (pos? (remaining)) (values! (merge first-result second-result)))))))
