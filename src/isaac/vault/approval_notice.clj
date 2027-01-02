(ns isaac.vault.approval-notice
  (:require [isaac.vault.length :as length]))

(def HOUR_MS (* 60 60 1000))
(def MAX_HISTORY 1024)

(defn- notice-name [name]
  (when (and name (re-matches #"[A-Za-z0-9][A-Za-z0-9 _-]{0,39}" name)) name))

(defn message [vault-name now {:keys [action params policy requested-length expires crew local-pass-name]}]
  (let [what   (case action "login" "sign in to" "call" "use the key for" "checkout" "check out on")
        choice (or requested-length (length/default-option policy))
        term   (case choice "once" "once" "standing" "until you end it" (str "for " (length/label policy choice)))
        mins   (quot (+ (- expires now) 59999) 60000)]
    (str (when-let [name (notice-name vault-name)] (str name " vault: "))
         (or local-pass-name (notice-name crew) "An agent") " wants to " what " " (:site params) " " term
         (when (= action "checkout") (str ", at most $" (:max params)))
         ". Approve within " mins (if (= 1 mins) " minute:" " minutes:"))))

(defn history [] (sorted-map))

(defn scope [{:keys [action params]}]
  [action (:site params) (when (= "checkout" action) (:max params))])

(defn request-number [{:keys [id]}]
  (parse-long (subs id 4)))

(defn- recent [history now]
  (subseq history > [now Long/MAX_VALUE]))

(defn within-window? [history now row]
  (let [scope (scope row)]
    (boolean (some #(= scope (val %)) (recent history now)))))

(defn clear [history row]
  (let [scope (scope row)]
    (reduce-kv (fn [result k v] (if (= scope v) (dissoc result k) result)) history history)))

(defn remember [history now row]
  (let [history (-> (into (sorted-map) (recent history now))
                    (clear row)
                    (assoc [(+ now HOUR_MS) (request-number row)] (scope row)))]
    ;; Drop the entry whose window ends first. The numbered ID breaks clock ties.
    (if (> (count history) MAX_HISTORY) (dissoc history (ffirst history)) history)))
