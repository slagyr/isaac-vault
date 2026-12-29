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

(defn- take! [{:keys [entries gate]} id]
  (locking gate
    (when-let [{:keys [timer] :as entry} (get @entries id)]
      (swap! entries dissoc id)
      (.cancel ^java.util.concurrent.Future timer false)
      entry)))

(defn put! [{:keys [entries gate timer executor] :as sessions} id context request now]
  (locking gate
    (when (or (nil? @entries) (contains? @entries id) (not (id? id)))
      (throw (ex-info "session unavailable" {})))
    (let [expire! #(when-let [entry (take! sessions id)] (close-context! executor (:context entry)))
          alarm (.schedule ^ScheduledThreadPoolExecutor timer ^Runnable expire! LIFETIME_MS TimeUnit/MILLISECONDS)]
      (swap! entries assoc id {:context context :request request :expires (+ now LIFETIME_MS) :timer alarm}))))

(defn collect! [{:keys [executor] :as sessions} id now audit!]
  (if-let [{:keys [context request expires]} (take! sessions id)]
    (try
      (if (<= expires now) UNKNOWN
          (let [state ((:session! executor) context)
                reply {:session state}]
            (when-not (and (= #{"cookies" "origins"} (set (keys state)))
                           (every? vector? (vals state))
                           (< (alength (.getBytes (json/write-json reply) java.nio.charset.StandardCharsets/UTF_8))
                              json/MAX_BODY_BYTES))
              (throw (ex-info "session unavailable" {})))
            (audit! request)
            reply))
      (catch Exception _ UNKNOWN)
      (finally (close-context! executor context)))
    UNKNOWN))
