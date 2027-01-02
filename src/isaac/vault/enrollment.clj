(ns isaac.vault.enrollment
  (:require [isaac.vault.approval :as approval]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store])
  (:import (com.yubico.webauthn CredentialRepository FinishRegistrationOptions RegistrationResult RelyingParty
                                StartRegistrationOptions)
           (com.yubico.webauthn.data AuthenticatorAttestationResponse AuthenticatorSelectionCriteria ByteArray
                                     PublicKeyCredential PublicKeyCredentialCreationOptions ResidentKeyRequirement
                                     RelyingPartyIdentity UserIdentity UserVerificationRequirement)
           (java.net URI)
           (java.security MessageDigest)
           (java.time Instant)
           (java.util Optional Set)))

(def LIFETIME_MS 300000)
(def PAGE_LIMIT 10)
(def ROOT_LIMIT 2)
(def PAGE_STRIKES 5)

(defn- relying-party [origin]
  (when-not (approval/https-origin? origin) (throw (ex-info "invalid approval origin" {})))
  (let [empty-repo (reify CredentialRepository
                     (getCredentialIdsForUsername [_ _] #{})
                     (getUserHandleForUsername [_ _] (Optional/empty))
                     (getUsernameForUserHandle [_ _] (Optional/empty))
                     (lookup [_ _ _] (Optional/empty))
                     (lookupAll [_ _] #{}))]
    (-> (RelyingParty/builder)
        (.identity (-> (RelyingPartyIdentity/builder) (.id (.getHost (URI. origin))) (.name "Isaac Vault") .build))
        (.credentialRepository empty-repo)
        (.origins (Set/of origin))
        .build)))

(defn- code-hash? [value]
  (and (string? value) (boolean (re-matches #"[A-Za-z0-9_-]{43}" value))))

(defn open
  ([conn origin bootstrap clock] (open conn origin bootstrap clock nil (fn [_ _ _])))
  ([conn origin {:keys [code-hash expires] :as bootstrap} clock witness! record-counter!]
   (when (and bootstrap (not (and (code-hash? code-hash) (pos-int? expires))))
     (throw (ex-info "invalid enrollment settings" {})))
   {:conn conn :rp (relying-party origin) :clock clock :witness! witness! :record-counter! record-counter!
    :active-keys #(store/active-keys conn)
    :ceremony (atom (when bootstrap {:kind :bootstrap :code-hash code-hash :expires expires}))}))

(defn backup-result! [{:keys [conn clock ceremony]} code-hash]
  (if-not (and ceremony (code-hash? code-hash))
    {:status "unavailable"}
    (locking conn
      (let [active (count (store/active-keys conn))]
        (case active
          0 {:status "unavailable"}
          1 (do (reset! ceremony {:kind :backup :code-hash code-hash :expires (+ (clock) LIFETIME_MS)})
                {:status "issued"})
          (cond-> {:status "full"} (< ROOT_LIMIT active) (assoc :active active)))))))

(defn issue-backup! [enrollment code-hash] (:status (backup-result! enrollment code-hash)))

(defn label-available? [keys label]
  (and (approval/label? label) (not-any? #(or (= label (:label %)) (= label (:id %))) keys)))

(defn issue-page! [{:keys [clock ceremony]} code-hash label by]
  ;; Called under the broker and connection locks, after the assertion commits.
  (reset! ceremony {:kind :page :code-hash code-hash :expires (+ (clock) LIFETIME_MS)
                    :label label :by by :strikes 0}))

(defn- code-matches? [hash code]
  (and (string? code) (<= 1 (count code) 128)
       (MessageDigest/isEqual (integrity/utf8 hash) (integrity/utf8 (integrity/hash-edn code)))))

(defn- accept-code! [{:keys [clock ceremony]} code]
  (when-let [{:keys [kind code-hash expires strikes]} @ceremony]
    (cond
      (<= expires (clock)) (do (reset! ceremony nil) false)
      (code-matches? code-hash code) true
      (= :page kind) (do (if (>= (inc strikes) PAGE_STRIKES)
                           (reset! ceremony nil)
                           (swap! ceremony update :strikes inc)) false))))

(defn- available? [{:keys [conn active-keys]} {:keys [kind label]}]
  (case kind
    :bootstrap (not (store/enrolled? conn))
    :backup (= 1 (count (active-keys)))
    :page (let [keys (active-keys)] (and (<= 1 (count keys) (dec PAGE_LIMIT)) (label-available? keys label)))
    false))

(defn- creation-options [^RelyingParty rp label]
  (let [user (-> (UserIdentity/builder) (.name label) (.displayName label)
                 (.id (ByteArray/fromBase64Url (integrity/nonce))) .build)
        selection (-> (AuthenticatorSelectionCriteria/builder)
                      (.userVerification UserVerificationRequirement/REQUIRED)
                      (.residentKey ResidentKeyRequirement/PREFERRED)
                      .build)]
    (.startRegistration rp (-> (StartRegistrationOptions/builder) (.user user)
                              (.authenticatorSelection selection) (.timeout LIFETIME_MS) .build))))

(defn begin! [{:keys [conn rp clock ceremony] :as enrollment} code supplied-label]
  (locking conn
    (when (accept-code! enrollment code)
      (let [{:keys [kind label] :as current} @ceremony
            label (if (= :page kind) label supplied-label)]
        (when (and (approval/label? label) (available? enrollment current))
          (let [^PublicKeyCredentialCreationOptions options (creation-options rp label)]
            (swap! ceremony assoc :options options :options-expires (+ (clock) LIFETIME_MS))
            (json/read-json (.toCredentialsCreateJson options))))))))

(defn- verified-key [^RelyingParty rp ^PublicKeyCredentialCreationOptions options proof]
  (try
    (let [credential (PublicKeyCredential/parseRegistrationResponseJson proof)
          ^AuthenticatorAttestationResponse response (.getResponse credential)
          data (json/read-json (String. (.getBytes (.getClientDataJSON response)) java.nio.charset.StandardCharsets/UTF_8))
          cross (get data "crossOrigin" false)]
      (when (and (false? cross) (not (contains? data "topOrigin")))
        (let [^RegistrationResult result (.finishRegistration rp (-> (FinishRegistrationOptions/builder)
                                                                   (.request options) (.response credential) .build))]
          (when (.isUserVerified result)
            {:registration {:id (.getBase64Url (.getId (.getKeyId result)))
                            :label (.getName (.getUser options))
                            :user-handle (.getBase64Url (.getId (.getUser options)))
                            :cose (.getBase64Url (.getPublicKeyCose result))}
             :count (.getSignatureCount result)}))))
    (catch Exception _ nil)))

(defn finish! [{:keys [conn rp clock ceremony witness! record-counter! active-keys] :as enrollment} code proof]
  (locking conn
    (if (accept-code! enrollment code)
      (let [{:keys [kind by expires options options-expires] :as current} @ceremony]
        (if (and options (< (clock) options-expires) (available? enrollment current)
                 (when-let [{:keys [registration count]} (verified-key rp options proof)]
                   (store/transaction! conn witness! #(Instant/ofEpochMilli (clock))
                     (fn [tx]
                       (let [now (clock)
                             {:keys [id label]} registration
                             keys (active-keys)
                             limit (if (= :page kind) PAGE_LIMIT ROOT_LIMIT)]
                         (when (and (< now (min expires options-expires)) (available? enrollment current)
                                    (label-available? keys label)
                                    (not-any? #(or (= id (:id %)) (= id (:label %))) keys)
                                    (store/enroll-key! tx (assoc registration :added-at now) limit))
                           (record-counter! tx id count)
                           (store/audit! tx (cond-> {:event :key/registered :key label} by (assoc :by by)))
                           true))))))
          (do (reset! ceremony nil) "registered")
          "refused"))
      "refused")))

(defn revoke!
  ([conn key-id] (revoke! conn nil key-id))
  ([conn witness! key-id] (revoke! conn witness! store/*audit-clock* key-id))
  ([conn witness! clock key-id]
   (when (and (string? key-id) (re-matches #"[a-zA-Z0-9_-]{1,2048}" key-id))
     (store/transaction! conn witness! clock
       (fn [tx]
         (when-let [key (some #(when (or (= key-id (:id %)) (= key-id (:label %))) %) (store/active-keys tx))]
           (when (store/revoke-key! tx key-id)
             (store/audit! tx {:event :key/revoked :key (:label key)})
             true)))))))
