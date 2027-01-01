(ns isaac.vault.secret-cache
  (:refer-clojure :exclude [read!])
  (:import (java.io Closeable)
           (java.util.concurrent ScheduledThreadPoolExecutor TimeUnit)))

(def HOUR_MS 3600000)
(def BYPASS #{:one-time-code})

(defn- cancel! [entry] (when-let [cancel (:cancel entry)] (cancel)))

(deftype SecretCache [state now schedule! stop!]
  Closeable
  (close [_]
    (locking state
      (let [[previous _] (reset-vals! state nil)]
        (doseq [{:keys [fields] :as alias} (vals previous)]
          (cancel! alias)
          (run! cancel! (vals fields)))))
    (stop!)))

(defn open
  ([now]
   (let [timer (doto (ScheduledThreadPoolExecutor. 1 (.factory (Thread/ofVirtual)))
                 (.setRemoveOnCancelPolicy true))]
     (open now
           (fn [delay task]
             (let [alarm (.schedule timer ^Runnable task delay TimeUnit/MILLISECONDS)]
               #(.cancel alarm false)))
           #(.shutdownNow timer))))
  ([now schedule! stop!] (SecretCache. (atom {}) now schedule! stop!)))

(defn aliases [^SecretCache cache] (keys @(.-state cache)))

(defn -remembered-count [^SecretCache cache]
  (count (for [{:keys [fields]} (vals @(.-state cache)) entry (vals fields) :when (contains? entry :value)] entry)))

(defn live-ticket? [^SecretCache cache [ref field] ticket]
  (let [snapshot @(.-state cache)
        now ((.-now cache))
        alias (get snapshot ref)
        entry (get-in alias [:fields field])]
    (and ticket (< now (:expires alias 0)) (< now (:expires entry 0)) (identical? ticket (:ticket entry)))))

(defn- drop-alias! [state ref]
  (let [{:keys [fields] :as alias} (get @state ref)]
    (swap! state dissoc ref)
    (cancel! alias)
    (run! cancel! (vals fields))))

(defn approved-until!
  "Replace the retention deadline with the end of the last approval for this alias."
  [^SecretCache cache ref expires]
  (let [state (.-state cache)]
    (locking state
      (when @state
        (let [now ((.-now cache))
              previous (get @state ref)]
          (when-not (< now (:expires previous 0)) (drop-alias! state ref))
          (if (and expires (< now expires))
            (when-not (= expires (:expires previous))
              (let [ticket (Object.)
                    cancel ((.-schedule! cache) (- expires now)
                            #(locking state
                               (when (identical? ticket (get-in @state [ref :ticket]))
                                 (drop-alias! state ref))))]
                (cancel! previous)
                (swap! state update ref assoc :expires expires :ticket ticket :cancel cancel)))
            (drop-alias! state ref)))))))

(defn discard!
  "Discard only the generations used, never a newer read of the same field."
  [^SecretCache cache tickets]
  (let [state (.-state cache)]
    (locking state
      (doseq [[[ref field] ticket] tickets
              :let [entry (get-in @state [ref :fields field])]
              :when (identical? ticket (:ticket entry))]
        (swap! state update-in [ref :fields] dissoc field)
        (cancel! entry)))))

(defn- reserve! [^SecretCache cache ref fields flight]
  (let [state (.-state cache)]
    (locking state
      (when @state
        (let [now ((.-now cache))]
          (when (<= (get-in @state [ref :expires] 0) now) (drop-alias! state ref))
          (reduce (fn [plan field]
                    (let [key [ref field]
                          entry (when-not (BYPASS field) (get-in @state [ref :fields field]))
                          entry (if (and (:expires entry) (<= (:expires entry) now))
                                  (do (discard! cache {key (:ticket entry)}) nil)
                                  entry)]
                      (cond
                        (:value entry) (assoc-in plan [:hits field] entry)
                        (:flight entry) (assoc-in plan [:wait field] entry)
                        :else (let [fresh {:ticket (Object.) :flight flight}]
                                (if (and (get @state ref) (not (BYPASS field)))
                                  (do (swap! state assoc-in [ref :fields field] fresh)
                                      (assoc-in plan [:own field] fresh))
                                  (assoc-in plan [:own field] {}))))))
                  {} (set fields)))))))

(defn- publish! [^SecretCache cache ref own values]
  (let [state (.-state cache)]
    (locking state
      (let [now ((.-now cache))]
        (doseq [[field {:keys [ticket]}] own
                :let [path [ref :fields field] value (get values field)]
                :when (and ticket (identical? ticket (:ticket (get-in @state path))))]
          (if (and value (< now (get-in @state [ref :expires])))
            (let [cancel ((.-schedule! cache) HOUR_MS #(discard! cache {[ref field] ticket}))]
              (swap! state assoc-in path {:ticket ticket :value value :expires (+ now HOUR_MS) :cancel cancel}))
            (discard! cache {[ref field] ticket})))))))

(defn- await! [flight remaining]
  (let [budget (remaining)]
    (when (pos? budget)
      (let [[kind value] (deref flight budget nil)]
        (case kind :ok value :failed (throw value) nil)))))

(defn read!
  "Read missing fields together. A field in flight can be shared by other approved uses.
   The caller still owns authorization and gets opaque generation tickets, not a cache handle."
  [cache ref fields remaining resolve!]
  (let [flight (promise)]
    (when-let [{:keys [hits wait own]} (and (pos? (remaining)) (reserve! cache ref fields flight))]
      (let [fresh (when (seq own)
                    (try
                      (let [values (when (pos? (remaining)) (resolve! (keys own)))]
                        (publish! cache ref own values)
                        (deliver flight [:ok values])
                        values)
                      (catch Throwable e
                        (publish! cache ref own nil)
                        (deliver flight [:failed e])
                        (throw e))))
            values (reduce-kv (fn [values field entry]
                                (if-let [value (get (await! (:flight entry) remaining) field)]
                                  (assoc values field value) (reduced nil)))
                              (merge (update-vals (or hits {}) :value) fresh) (or wait {}))]
        (when (and (= (set fields) (set (keys values))) (pos? (remaining)))
          {:values values
           :tickets (into {} (keep (fn [[field entry]]
                                     (when-let [ticket (:ticket entry)] [[ref field] ticket])))
                          (merge hits wait own))})))))
