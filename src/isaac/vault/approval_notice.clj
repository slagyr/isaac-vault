(ns isaac.vault.approval-notice
  (:require [isaac.vault.length :as length]
            [isaac.vault.request :as request]))

(def HOUR_MS (* 60 60 1000))
(def MAX_HISTORY 1024)

(defn message [vault-name now {:keys [action params policy requested-length expires] :as row}]
  (let [what   (case action "login" "sign in to" "call" "use the key for" "checkout" "check out on")
        choice (or requested-length (length/default-option policy))
        term   (case choice "once" "once" "standing" "until I end it" (str "for " (length/label policy choice)))
        mins   (quot (+ (- expires now) 59999) 60000)]
    (str (when vault-name (str vault-name " vault: "))
         (request/asker row) " wants to " what " " (:site params) " " term
         (when (= action "checkout") (str ", at most $" (:max params)))
         ". Approve within " mins (if (= 1 mins) " minute:" " minutes:"))))

(defn history [] (sorted-map))

(defn- scope [{:keys [action params crew local-pass-name]}]
  [(if local-pass-name [:pass local-pass-name] [:crew crew]) action (:site params) (:max params)])

(defn- index [at id]
  [(+ at HOUR_MS) (parse-long (subs id 4))])

(defn- remember [history until at scope]
  ;; Drop the entries whose effect ends first. The numbered ID breaks clock ties.
  (let [history (assoc history until {:from at :scope scope})]
    (if (> (count history) MAX_HISTORY) (dissoc history (ffirst history)) history)))

(defn- prune [history now]
  (reduce dissoc history (map key (subseq history <= [now Long/MAX_VALUE]))))

(defn opened
  "Returns [new history, quiet?]. A non-quiet request can suppress repeats only once it expires,
   unless it is explicitly denied sooner. Quiet expirations never extend the window."
  [history {:keys [id created-at expires] :as row}]
  (let [history (prune history created-at)
        scope   (scope row)
        quiet?  (boolean (some #(and (= scope (:scope %)) (<= (:from %) created-at)) (vals history)))]
    [(if quiet? history (remember history (index created-at id) expires scope)) quiet?]))

(defn- forget-scope [history scope]
  (reduce-kv (fn [result k v] (if (= scope (:scope v)) (dissoc result k) result)) history history))

(defn denied [history now {:keys [id] :as row}]
  (let [scope (scope row)]
    ;; A denial starts a fresh hour, replacing any earlier window for this scope.
    (remember (forget-scope (prune history now) scope) (index now id) now scope)))

(defn approved [history row]
  (forget-scope history (scope row)))
