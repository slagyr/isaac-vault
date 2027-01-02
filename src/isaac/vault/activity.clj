(ns isaac.vault.activity
  (:require [clojure.string :as str]
            [isaac.vault.store :as store])
  (:import (java.time Instant LocalDate ZoneId ZonedDateTime)
           (java.time.format DateTimeFormatter)
           (java.util Locale)))

(def LINE_LIMIT 200)
(def TIME_FORMAT (DateTimeFormatter/ofPattern "HH:mm" Locale/ROOT))
(def USE_LABELS {"login" "Signed in" "call" "Used a key" "checkout" "Checked out"})
(def ACTION_LABELS {"login" "Sign in" "call" "Use a key" "checkout" "Check out"})

(defn- text [value] (when (and (string? value) (not (str/blank? value))) value))

(defn- decision [kind what action site]
  {:kind kind :what what :site (text site) :detail (ACTION_LABELS action)})

(defn- use-line [action site]
  (when-let [what (USE_LABELS action)]
    {:kind (if (= "login" action) :login :use) :what what :site (text site) :group? true}))

(defn- failed [action site] (assoc (decision :no "Failed" action site) :group? true))

(defn- successful-code? [code] (and (integer? code) (<= 200 code 399)))

(defn- line [{:keys [event site key action code outcome by]}]
  (case event
    :request/approved (assoc (decision :ok "Approved" action site) :by (text key))
    :request/denied (decision :no "Denied" action site)
    :grant/revoked (decision :no "Ended" action site)
    :action/executed (use-line action site)
    :action/failed (failed action site)
    :call/answered (if (successful-code? code) (use-line "call" site) (failed "call" site))
    :call/streamed (case outcome
                     :used (use-line "call" site)
                     :failed (failed "call" site)
                     ;; Older streams did not record whether a failing call was sent.
                     nil (when (and (text site) (successful-code? code)) (use-line "call" site))
                     nil)
    :key/registered (if by {:kind :ok :what "Device added" :site (text key) :by (text by)}
                          {:kind :ok :what "Device added" :by (text key)})
    :key/revoked (if by {:kind :no :what "Device removed" :site (text key) :by (text by)}
                        {:kind :no :what "Device removed" :by (text key)})
    nil))

(defn- midnight [^LocalDate date ^ZoneId zone]
  (-> (.atStartOfDay date zone) .toInstant .toEpochMilli))

(defn- today [^Instant now ^ZoneId zone] (.toLocalDate (.atZone now zone)))

(defn- range-ms [^LocalDate today zone]
  [(midnight (.minusDays today 6) zone) (midnight (.plusDays today 1) zone)])

(defn- heading [^LocalDate today day]
  (cond (= today day) "Today" (= (.minusDays today 1) day) "Yesterday" :else (str day)))

(defn- add-line [{:keys [lines groups] :as state} day clock {:keys [group? what detail site] :as row}]
  (let [group (when group? [day what detail site])]
    (if-let [i (get groups group)]
      (update-in state [:lines i 1 :times] (fnil inc 1))
      (if (= LINE_LIMIT (count lines))
        (assoc state :more? true)
        (cond-> (update state :lines conj [day (assoc (dissoc row :group?) :time clock)])
          group (assoc-in [:groups group] (count lines)))))))

(defn summarize
  "Project newest-first audit events onto display-only rows, keeping just the newest 200 lines."
  [^Instant now ^ZoneId zone events]
  (let [today (today now zone)
        [start end] (range-ms today zone)
        {:keys [lines more?]}
        (reduce (fn [state event]
                  (if-let [row (line event)]
                    (if-let [^Instant time (store/audit-time (:time event))]
                      (if (<= start (.toEpochMilli time) (dec end))
                        (let [^ZonedDateTime local (.atZone time zone)]
                          (add-line state (.toLocalDate local) (.format local TIME_FORMAT) row))
                        state)
                      state)
                    state))
                {:lines [] :groups {} :more? false} events)]
    {:days (mapv (fn [day-lines] [(heading today (ffirst day-lines)) (mapv second day-lines)])
                 (partition-by first lines))
     :more? more?}))

(defn recent [conn now zone]
  (let [[start end] (range-ms (today now zone) zone)]
    (summarize now zone (store/audit-window conn start end))))
