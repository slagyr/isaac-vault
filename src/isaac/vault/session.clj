(ns isaac.vault.session
  (:require [isaac.vault.json :as json])
  (:import (java.io Closeable)
           (java.util.concurrent ScheduledThreadPoolExecutor TimeUnit)))

(def LIFETIME_MS 300000)
(def UNKNOWN {:error "unknown session"})

(defn id? [id] (and (string? id) (boolean (re-matches #"s-[A-Za-z0-9_-]{1,64}" id))))

(defn close-context! [executor context]
  (when-let [close! (:close! executor)]
    (try (close! context) (catch Exception _ nil))))

(defrecord Sessions [entries gate timer executor]
  Closeable
  (close [_]
    (let [[previous _] (locking gate (reset-vals! entries nil))]
      (.shutdownNow ^ScheduledThreadPoolExecutor timer)
      (doseq [{:keys [context]} (vals previous)] (close-context! executor context)))))

(defn open [executor]
  (->Sessions (atom {}) (Object.)
              (doto (ScheduledThreadPoolExecutor. 1 (.factory (Thread/ofVirtual)))
                (.setRemoveOnCancelPolicy true)) executor))

(defn- take! [{:keys [entries gate]} id guided?]
  (locking gate
    (when-let [{:keys [timer] :as entry} (get @entries id)]
      (when (or (nil? guided?) (= guided? (:guided? entry)))
        (swap! entries dissoc id)
        (.cancel ^java.util.concurrent.Future timer false)
        entry))))

(defn drop! [{:keys [executor] :as sessions} id]
  (when-let [entry (take! sessions id nil)] (close-context! executor (:context entry))))

(defn put! [{:keys [entries gate timer] :as sessions} id context request expires now guided?]
  (locking gate
    (when (or (nil? @entries) (contains? @entries id) (not (id? id)) (<= expires now))
      (throw (ex-info "session unavailable" {})))
    (let [alarm (.schedule ^ScheduledThreadPoolExecutor timer ^Runnable #(drop! sessions id)
                           (- expires now) TimeUnit/MILLISECONDS)]
      (swap! entries assoc id {:context context :request request :expires expires :timer alarm
                               :guided? guided? :operation-lock (Object.) :looked? (volatile! false)}))))

(defn- storage-state? [state]
  (and (map? state) (= #{"cookies" "origins"} (set (keys state))) (every? vector? (vals state))))

(defn collect! [{:keys [executor] :as sessions} id now audit!]
  (if-let [{:keys [context request expires]} (take! sessions id false)]
    (try
      (if (<= expires now) UNKNOWN
          (let [state ((:session! executor) context)
                reply {:session state}]
            (when-not (and (storage-state? state) (< (json/utf8-size (json/write-json reply)) json/MAX_SESSION_BYTES))
              (throw (ex-info "session unavailable" {})))
            (audit! request)
            reply))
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

(defn guide! [{:keys [entries executor] :as sessions} id {:keys [op] :as command} clock vault audit!]
  (if-let [{:keys [context request expires operation-lock looked?]} (get @entries id)]
    (locking operation-lock
      (cond
        (not (and (= operation-lock (get-in @entries [id :operation-lock])) (get-in @entries [id :guided?]))) UNKNOWN
        (<= expires (clock)) (do (drop! sessions id) UNKNOWN)
        :else
        (try
          (let [read! (fn [field]
                        (when (< (clock) expires)
                          (get (vault (get-in request [:policy :ref]) #{field}) field)))
                raw ((:guide! executor) context command read!)
                reply (guided-reply op raw)]
            (when (or (not= op "look") (not @looked?))
              (audit! request op (get raw "label"))
              (when (= op "look") (vreset! looked? true)))
            (when (or (get raw "session") (get raw "closed")) (drop! sessions id))
            (if (<= expires (clock)) (do (drop! sessions id) UNKNOWN) reply))
          (catch Exception _
            (drop! sessions id)
            UNKNOWN))))
    UNKNOWN))
