(ns isaac.vault.length)

(def OPTIONS [["once" "Once" 0] ["day" "1 day" 86400] ["month" "30 days" 2592000]
              ["year" "1 year" 31536000] ["standing" "Until I end it" Long/MAX_VALUE]])
(def MAX_LEASE_SECONDS 31536000)

(defn limit [{:keys [tier lease-seconds]}]
  (case tier :per-use 0 :lease lease-seconds :standing Long/MAX_VALUE))

(defn request-option [value]
  (some (fn [[id label _]]
          (when (or (= value id) (= value label) (= [value id] ["until ended" "standing"])) id))
        OPTIONS))

(defn allowed? [policy choice]
  (or (= "policy" choice)
      (some (fn [[id _ seconds]] (and (= id choice) (<= seconds (limit policy)))) OPTIONS)))

(defn effective-policy [policy choice]
  (cond
    (or (nil? choice) (= "policy" choice)) policy
    (allowed? policy choice)
    (let [seconds (some (fn [[id _ seconds]] (when (= id choice) seconds)) OPTIONS)
          base (dissoc policy :lease-seconds)]
      (cond
        (zero? seconds) (assoc base :tier :per-use)
        (= Long/MAX_VALUE seconds) (assoc base :tier :standing)
        :else (assoc base :tier :lease :lease-seconds seconds)))))

(defn default-option [policy]
  (or (some (fn [[id _ seconds]] (when (= seconds (limit policy)) id)) OPTIONS) "policy"))
