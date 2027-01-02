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
  ([conn origin {:keys [code-hash expires]} clock witness! record-counter!]
   (when-not (and (code-hash? code-hash) (pos-int? expires))
     (throw (ex-info "invalid enrollment settings" {})))
   {:conn conn :rp (relying-party origin) :clock clock :witness! witness! :record-counter! record-counter!
    :ceremony (atom {:kind :bootstrap :code-hash code-hash :expires expires})}))

(defn issue-backup! [{:keys [conn clock ceremony]} code-hash]
  (if-not (and ceremony (code-hash? code-hash))
    "unavailable"
    (locking conn
      (case (count (store/active-keys conn))
        0 "unavailable"
        1 (do (reset! ceremony {:kind :backup :code-hash code-hash :expires (+ (clock) LIFETIME_MS)})
              "issued")
        "full"))))

(defn- authorized? [{:keys [conn clock ceremony]} code]
  (let [{:keys [kind code-hash expires]} @ceremony]
    (and kind (string? code) (<= 1 (count code) 128) (< (clock) expires)
         (MessageDigest/isEqual (integrity/utf8 code-hash) (integrity/utf8 (integrity/hash-edn code)))
         (case kind
           :bootstrap (not (store/enrolled? conn))
           :backup (= 1 (count (store/active-keys conn)))))))

(defn- creation-options [^RelyingParty rp label]
  (let [user (-> (UserIdentity/builder) (.name label) (.displayName label)
                 (.id (ByteArray/fromBase64Url (integrity/nonce))) .build)
        selection (-> (AuthenticatorSelectionCriteria/builder)
                      (.userVerification UserVerificationRequirement/REQUIRED)
                      (.residentKey ResidentKeyRequirement/PREFERRED)
                      .build)]
    (.startRegistration rp (-> (StartRegistrationOptions/builder) (.user user)
                              (.authenticatorSelection selection) (.timeout LIFETIME_MS) .build))))

(defn begin! [{:keys [conn rp clock ceremony] :as enrollment} code label]
  (locking conn
    (when (and (string? label) (re-matches #"[a-zA-Z0-9_-]{1,64}" label) (authorized? enrollment code))
      (let [^PublicKeyCredentialCreationOptions options (creation-options rp label)]
        (swap! ceremony assoc :options options :options-expires (+ (clock) LIFETIME_MS))
        (json/read-json (.toCredentialsCreateJson options))))))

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

(defn finish! [{:keys [conn rp clock ceremony witness! record-counter!] :as enrollment} code proof]
  (locking conn
    (let [{:keys [options options-expires]} @ceremony]
      (if (and options (< (clock) options-expires) (authorized? enrollment code)
               (when-let [{:keys [registration count]} (verified-key rp options proof)]
                 (store/transaction! conn witness! #(Instant/ofEpochMilli (clock))
                   (fn [tx]
                     (when (and (< (clock) options-expires) (authorized? enrollment code) (store/enroll-key! tx registration))
                       (record-counter! tx (:id registration) count)
                       (store/audit! tx {:event :key/registered :key (:label registration)})
                       true)))))
        (do (reset! ceremony nil) "registered")
        "refused"))))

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
