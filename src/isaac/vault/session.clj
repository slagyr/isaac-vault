(ns isaac.vault.session
  (:require [isaac.vault.json :as json])
  (:import (java.io Closeable)
           (java.time Instant)
           (java.util.concurrent ScheduledThreadPoolExecutor TimeUnit)))

(def LIFETIME_MS 300000)
(def UNKNOWN {:error "unknown session"})

(defn id? [id] (and (string? id) (boolean (re-matches #"s-[A-Za-z0-9_-]{1,64}" id))))

(defn close-context! [executor context]
  (when-let [close! (:close! executor)]
    (try (close! context) (catch Exception _ nil))))

(defn- end-guided! [entry state]
  (when-let [guided-state (get-in entry [:request :guided-state])]
    (reset! guided-state state)))

(defrecord Sessions [entries gate timer executor]
  Closeable
  (close [_]
    (let [previous (locking gate
                     (let [[previous _] (reset-vals! entries nil)]
                       (doseq [entry (vals previous)] (end-guided! entry :closed))
                       previous))]
      (.shutdownNow ^ScheduledThreadPoolExecutor timer)
      (doseq [{:keys [context ended! guided?]} (vals previous)]
        (when guided? (ended! :closed))
        (close-context! executor context)))))

(defn open [executor]
  (->Sessions (atom {}) (Object.)
              (doto (ScheduledThreadPoolExecutor. 1 (.factory (Thread/ofVirtual)))
                (.setRemoveOnCancelPolicy true)) executor))

(defn- take! [{:keys [entries gate]} id guided? state]
  (locking gate
    (when-let [{:keys [timer] :as entry} (get @entries id)]
      (when (or (nil? guided?) (= guided? (:guided? entry)))
        (end-guided! entry state)
        (swap! entries dissoc id)
        (.cancel ^java.util.concurrent.Future timer false)
        entry))))

(defn drop! [{:keys [executor] :as sessions} id state]
  (when-let [entry (take! sessions id nil state)]
    (try
      (when (:guided? entry) ((:ended! entry) state))
      (finally (close-context! executor (:context entry))))
    true))

(defn put! [{:keys [entries gate timer] :as sessions} id context request expires now guided? ended!]
  (locking gate
    (when (or (nil? @entries) (contains? @entries id) (not (id? id)) (<= expires now))
      (throw (ex-info "session unavailable" {})))
    (let [alarm (.schedule ^ScheduledThreadPoolExecutor timer ^Runnable #(drop! sessions id :expired)
                           (- expires now) TimeUnit/MILLISECONDS)]
      (swap! entries assoc id {:context context :request request :expires expires :timer alarm
                               :guided? guided? :ended! ended! :operation-lock (Object.) :looked? (volatile! false)}))))

(defn- storage-state? [state]
  (and (map? state) (= #{"cookies" "origins"} (set (keys state))) (every? vector? (vals state))))

(defn collect! [{:keys [executor] :as sessions} id now authorize? audit!]
  (if-let [{:keys [context request expires]} (take! sessions id false nil)]
    (try
      (if (or (<= expires now) (not (authorize? request))) UNKNOWN
          (let [state ((:session! executor) context)
                reply {:session state}]
            (when-not (and (storage-state? state) (< (json/utf8-size (json/write-json reply)) json/MAX_SESSION_BYTES))
              (throw (ex-info "session unavailable" {})))
            (if (authorize? request)
              (do (audit! request) reply)
              UNKNOWN)))
      (catch Exception _ UNKNOWN)
      (finally (close-context! executor context)))
    UNKNOWN))

(defn- guided-reply [op {:strs [session address] :as reply}]
  (let [reply (select-keys reply ["session" "address" "page" "choices" "ok" "error" "blocked" "blockedDestinationRedacted"])]
    (cond
      (and (= op "finish") (storage-state? session) (string? address)
           (< (json/utf8-size (json/write-json reply)) json/MAX_SESSION_BYTES))
      (select-keys reply ["session" "address" "blocked" "blockedDestinationRedacted"])

      (or session (empty? reply) (>= (json/utf8-size (json/write-json reply)) json/MAX_BODY_BYTES))
      {"error" "sign-in response too large"}

      :else (dissoc reply "address"))))

(defn guide! [{:keys [entries executor] :as sessions} id {:keys [op] :as command} clock authorize? read-field! audit! completed!]
  (if-let [{:keys [context request expires operation-lock looked? guided?]} (get @entries id)]
    (locking operation-lock
      (let [remaining #(- expires (.toEpochMilli ^Instant (clock)))
            active? #(and guided? (= operation-lock (get-in @entries [id :operation-lock])))
            authorized? #(and (active?) (pos? (remaining)) (authorize? request))]
        (cond
          (not (active?)) UNKNOWN
          (not (pos? (remaining))) (do (drop! sessions id :expired) UNKNOWN)
          (not (authorized?)) (do (drop! sessions id :closed) UNKNOWN)
          :else
          (try
            (let [read! (fn [field] (read-field! request field #(if (authorized?) (remaining) 0) authorized?))
                  raw ((:guide! executor) context command read!)
                  reply (guided-reply op raw)]
              (if-not (and (pos? (remaining)) (active?))
                (do (drop! sessions id :expired) UNKNOWN)
                (do
                  (when (or (not= op "look") (not @looked?))
                    (audit! request op (get raw "label"))
                    (when (= op "look") (vreset! looked? true)))
                  (cond
                    (not (pos? (remaining))) (do (drop! sessions id :expired) UNKNOWN)
                    (not (authorized?)) (do (drop! sessions id :closed) UNKNOWN)
                    (get reply "session") (if (drop! sessions id :finished)
                                            (do (completed! request) reply)
                                            UNKNOWN)
                    (or (get raw "closed") (get raw "session")) (do (drop! sessions id :closed) reply)
                    :else reply))))
            (catch Exception _
              (drop! sessions id (if (pos? (remaining)) :closed :expired))
              UNKNOWN)))))
    UNKNOWN))
