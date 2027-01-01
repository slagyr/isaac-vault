(ns isaac.vault.grants
  (:require [clojure.edn :as edn]
            [isaac.vault.approval :as approval]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.length :as length]
            [isaac.vault.store :as store]))

(defn- tag [key id action site state body]
  (integrity/mac key ["grant/v1" id action site state body]))

(defn- matches-tag? [key {:keys [id action site state body tag]}]
  (integrity/authentic? key ["grant/v1" id action site state body] tag))

(defn- counter-tag-value [credential count] ["sign-count/v1" credential count])

(defn prior-count [tx key credential]
  (if-let [{:keys [count tag]} (first (store/query tx ["SELECT count, tag FROM counters WHERE credential = ?" credential]))]
    (if (integrity/authentic? key (counter-tag-value credential count) tag)
      count
      (throw (ex-info "invalid stored counter" {})))
    0))

(defn advance-counter! [tx key credential count]
  (store/execute! tx [(str "INSERT INTO counters (credential,count,tag) VALUES (?,?,?) "
                          "ON CONFLICT(credential) DO UPDATE SET count=excluded.count, tag=excluded.tag")
                     credential count (integrity/mac key (counter-tag-value credential count))]))

(defn- change-state! [tx key {:keys [id action site state body tag]} next-state]
  (= 1 (store/execute! tx [(str "UPDATE grants SET state = ?, tag = ? "
                               "WHERE id = ? AND state = ? AND tag = ?")
                          next-state (integrity/mac key ["grant/v1" id action site next-state body]) id state tag])))

(defn- absolute-expiry [now {:keys [tier lease-seconds]} request-expires]
  (case tier
    :standing Long/MAX_VALUE
    :per-use request-expires
    :lease (+ now (* 1000 lease-seconds))))

(defn- effective [{:keys [policy length]}] (length/effective-policy policy length))

(defn- authorization [{:keys [credential expires-at envelope]}]
  {:id (:id envelope) :credential credential :expires-at expires-at :tier (:tier (effective envelope))})

(defn issue-and-claim! [tx key {:keys [id action params expires] :as envelope} proof verified now]
  (let [terms (effective envelope)
        expiry (absolute-expiry now terms expires)
        site (:site params)
        state "active"
        body (integrity/encode-edn {:envelope envelope :proof proof :credential (:credential verified)
                                   :prior-count (:prior-count verified) :granted-at now :expires-at expiry})
        row {:id id :action action :site site :state state :body body :tag (tag key id action site state body)}]
    (store/execute! tx ["INSERT INTO grants (id,action,site,state,body,tag) VALUES (?,?,?,?,?,?)"
                       id action site state body (:tag row)])
    (when (and (= :per-use (:tier terms)) (not= "call" action)) (change-state! tx key row "spent"))
    (when (not= "call" action) (store/record-grant-use! tx id now))
    (authorization {:credential (:credential verified) :expires-at expiry :envelope envelope})))

(defn- verify-grant [verifier {:keys [id action site body]}]
  (try
    (let [{:keys [envelope proof credential prior-count granted-at expires-at] :as grant} (edn/read-string body)
          {:keys [params expires]} envelope
          terms (effective envelope)
          verdict (approval/verify verifier (approval/challenge envelope) proof prior-count)]
      (when (and (= [id action site] [(:id envelope) (:action envelope) (:site params)])
                 (= (:origin verifier) (:origin envelope))
                 (integer? prior-count) (<= 0 prior-count)
                 (integer? granted-at) (< granted-at expires)
                 terms (= expires-at (absolute-expiry granted-at terms expires))
                 (= credential (:credential verdict)) (some? credential))
        grant))
    (catch Exception _ nil)))

(defn- eligible [tx key verifier {:keys [id action params policy]} now rows]
  (some (fn [row]
          (if-let [grant (and (matches-tag? key row) (verify-grant verifier row))]
            (when (and (= policy (get-in grant [:envelope :policy]))
                       (= params (get-in grant [:envelope :params]))
                       (<= (:granted-at grant) now) (< now (:expires-at grant)))
              (assoc row :authorization (authorization grant)))
            (do (store/audit! tx (cond-> {:event :grant/invalid :reason "bad-signature"} id (assoc :id id))) nil)))
        rows))

(defn active! [tx key verifier {:keys [action params] :as intent} now]
  (eligible tx key verifier intent now
            (store/query tx [(str "SELECT * FROM grants WHERE action = ? AND site = ? AND state = 'active' "
                                  "ORDER BY rowid DESC") action (:site params)])))

(defn reusable! [tx key verifier intent now]
  (when-let [row (active! tx key verifier intent now)]
    (when (or (not= :per-use (get-in row [:authorization :tier])) (change-state! tx key row "spent"))
      (store/record-grant-use! tx (:id row) now)
      (:authorization row))))

(defn claim-call! [tx key verifier intent now id]
  (when-let [row (eligible tx key verifier intent now
                           (store/query tx ["SELECT * FROM grants WHERE id = ? AND state = 'active'" id]))]
    (when (or (not= :per-use (get-in row [:authorization :tier])) (change-state! tx key row "spent"))
      (store/record-grant-use! tx (:id row) now)
      (:authorization row))))

(defn revoke! [tx key id]
  (when-let [row (first (store/query tx ["SELECT * FROM grants WHERE id = ? AND state IN ('active','spent')" id]))]
    (when (and (matches-tag? key row) (change-state! tx key row "revoked"))
      (store/audit! tx {:event :grant/revoked :id id})
      true)))

(defn live-until
  "Latest expiry across the configured selectors that can use this alias, including older grants."
  [tx key verifier selectors now]
  (reduce (fn [latest [[action site] policy]]
            (reduce (fn [latest row]
                      (if-let [grant (and (matches-tag? key row) (verify-grant verifier row))]
                        (if (and (= policy (get-in grant [:envelope :policy]))
                                 (<= (:granted-at grant) now) (< now (:expires-at grant)))
                          (max latest (:expires-at grant)) latest)
                        latest))
                    latest (store/query tx ["SELECT * FROM grants WHERE action = ? AND site = ? AND state = 'active'"
                                            action site])))
          0 selectors))

(defn- verified-row [tx key verifier id]
  (when-let [row (first (store/query tx ["SELECT * FROM grants WHERE id = ? AND state IN ('active','spent')" id]))]
    (when (matches-tag? key row) (verify-grant verifier row))))

(defn usable? [tx key verifier {:keys [id credential expires-at]} now]
  (and (< now expires-at)
       (or (nil? credential)
           (= credential (:credential (verified-row tx key verifier id))))))

(defn approved [tx key verifier policy now in-use]
  (let [counts (store/grant-uses-today tx now)]
    (into []
          (keep (fn [{:keys [id action site state] :as row}]
                  (when-let [{:keys [envelope granted-at expires-at]} (and (matches-tag? key row) (verify-grant verifier row))]
                    (let [ends (if (= "spent" state) (get in-use id 0) expires-at)]
                      (when (and (= (get policy [action site]) (:policy envelope)) (<= granted-at now) (< now ends))
                        {:id id :action action :site site :granted-at granted-at :expires-at ends
                         :tier (:tier (effective envelope)) :uses (get counts id 0)})))))
          (store/query tx ["SELECT * FROM grants WHERE state IN ('active','spent') ORDER BY rowid DESC"]))))
