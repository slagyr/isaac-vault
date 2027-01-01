(ns isaac.vault.grants
  (:require [clojure.edn :as edn]
            [isaac.vault.approval :as approval]
            [isaac.vault.integrity :as integrity]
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

(defn- authorization [grant]
  (assoc (select-keys grant [:credential :expires-at]) :id (get-in grant [:envelope :id])))

(defn issue-and-claim! [tx key {:keys [id action params policy expires] :as envelope} proof verified now]
  (let [site (:site params)
        state "active"
        body (integrity/encode-edn {:envelope envelope :proof proof :credential (:credential verified)
                                   :prior-count (:prior-count verified) :granted-at now
                                   :expires-at (absolute-expiry now policy expires)})
        row {:id id :action action :site site :state state :body body :tag (tag key id action site state body)}]
    (store/execute! tx ["INSERT INTO grants (id,action,site,state,body,tag) VALUES (?,?,?,?,?,?)"
                       id action site state body (:tag row)])
    (when (or (not (and (= :per-use (:tier policy)) (not= "call" action))) (change-state! tx key row "spent"))
      {:id id :credential (:credential verified) :expires-at (absolute-expiry now policy expires)})))

(defn- verify-grant [verifier {:keys [id action site body]}]
  (try
    (let [{:keys [envelope proof credential prior-count granted-at expires-at] :as grant} (edn/read-string body)
          {:keys [policy params expires]} envelope
          verdict (approval/verify verifier (approval/challenge envelope) proof prior-count)]
      (when (and (= [id action site] [(:id envelope) (:action envelope) (:site params)])
                 (= (:origin verifier) (:origin envelope))
                 (integer? prior-count) (<= 0 prior-count)
                 (integer? granted-at) (< granted-at expires)
                 (= expires-at (absolute-expiry granted-at policy expires))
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

(defn reusable! [tx key verifier {:keys [policy] :as intent} now]
  (when-let [row (active! tx key verifier intent now)]
    (when (or (not= :per-use (:tier policy)) (change-state! tx key row "spent"))
      (:authorization row))))

(defn claim-call! [tx key verifier {:keys [policy] :as intent} now id]
  (when-let [row (eligible tx key verifier intent now
                           (store/query tx ["SELECT * FROM grants WHERE id = ? AND state = 'active'" id]))]
    (when (or (not= :per-use (:tier policy)) (change-state! tx key row "spent"))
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

(defn usable? [tx key verifier {:keys [id credential expires-at]} now]
  (and (< now expires-at)
       (or (nil? credential)
           (and (some #(= credential (:id %)) (vals (:entries verifier)))
                (when-let [row (first (store/query tx ["SELECT * FROM grants WHERE id = ? AND state IN ('active','spent')" id]))]
                  (matches-tag? key row))))))
