(ns isaac.vault.length
  (:require [clojure.string :as str])
  (:import (java.time Duration)))

(def MAX_LEASE_SECONDS 31536000)
(def OPTIONS [["once" "Once" 0] ["day" "1 day" 86400] ["month" "30 days" 2592000]
              ["year" "1 year" MAX_LEASE_SECONDS] ["standing" "Until I end it" Long/MAX_VALUE]])
(defn- limit [{:keys [tier lease-seconds]}]
  (case tier :per-use 0 :lease lease-seconds :standing Long/MAX_VALUE))

(def ^:private SECONDS (into {} (map (fn [[id _ seconds]] [id seconds])) OPTIONS))
(def ^:private REQUEST_OPTIONS
  (into {"until ended" "standing"}
        (mapcat (fn [[id label _]] [[id id] [label id]]) OPTIONS)))

(defn request-option [value] (get REQUEST_OPTIONS value))

(defn allowed? [policy choice]
  (if (= "policy" choice)
    (= :lease (:tier policy))
    (when-let [seconds (get SECONDS choice)] (<= seconds (limit policy)))))

(defn effective-policy [policy choice]
  (cond
    (nil? choice) policy
    (and (= "policy" choice) (= :lease (:tier policy))) policy
    :else (when-let [seconds (get SECONDS choice)]
            (when (<= seconds (limit policy))
              (let [base (dissoc policy :lease-seconds)]
                (cond
                  (zero? seconds) (assoc base :tier :per-use)
                  (= Long/MAX_VALUE seconds) (assoc base :tier :standing)
                  :else (assoc base :tier :lease :lease-seconds seconds)))))))

(defn default-option [policy]
  (or (some (fn [[id _ seconds]] (when (= seconds (limit policy)) id)) OPTIONS) "policy"))

(defn duration-text [seconds]
  (let [duration (Duration/ofSeconds seconds)
        parts [[(.toDays duration) "day"] [(.toHoursPart duration) "hour"]
               [(.toMinutesPart duration) "minute"] [(.toSecondsPart duration) "second"]]]
    (str/join ", " (for [[n unit] parts :when (pos? n)]
                     (str n " " unit (when (> n 1) "s"))))))

(defn label [policy choice]
  (if (= "policy" choice)
    (duration-text (:lease-seconds policy))
    (some (fn [[id text]] (when (= id choice) text)) OPTIONS)))
