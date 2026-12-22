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

(defn open
  ([conn origin bootstrap clock] (open conn origin bootstrap clock nil (fn [_ _ _])))
  ([conn origin {:keys [code-hash expires]} clock witness! record-counter!]
   (when-not (and (string? code-hash) (re-matches #"[A-Za-z0-9_-]{43}" code-hash) (pos-int? expires))
     (throw (ex-info "invalid enrollment settings" {})))
   {:conn conn :rp (relying-party origin) :code-hash code-hash :expires expires :clock clock
    :witness! witness! :record-counter! record-counter! :pending (atom nil)}))

(defn- authorized? [{:keys [conn clock expires code-hash]} code]
  (and (string? code) (<= 1 (count code) 128) (< (clock) expires)
       (MessageDigest/isEqual (integrity/utf8 code-hash) (integrity/utf8 (integrity/hash-edn code)))
       (not (store/enrolled? conn))))

(defn- creation-options [^RelyingParty rp label]
  (let [user (-> (UserIdentity/builder) (.name label) (.displayName label)
                 (.id (ByteArray/fromBase64Url (integrity/nonce))) .build)
        selection (-> (AuthenticatorSelectionCriteria/builder)
                      (.userVerification UserVerificationRequirement/REQUIRED)
                      (.residentKey ResidentKeyRequirement/PREFERRED)
                      .build)]
    (.startRegistration rp (-> (StartRegistrationOptions/builder) (.user user)
                              (.authenticatorSelection selection) (.timeout LIFETIME_MS) .build))))

(defn begin! [{:keys [conn rp clock pending] :as enrollment} code label]
  (locking conn
    (when (and (string? label) (re-matches #"[a-zA-Z0-9_-]{1,64}" label) (authorized? enrollment code))
      (let [^PublicKeyCredentialCreationOptions options (creation-options rp label)]
        (reset! pending {:options options :expires (+ (clock) LIFETIME_MS)})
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

(defn finish! [{:keys [conn rp clock pending witness! record-counter!] :as enrollment} code proof]
  (locking conn
    (let [{:keys [options expires]} @pending]
      (if (and options (< (clock) expires) (authorized? enrollment code)
               (when-let [{:keys [registration count]} (verified-key rp options proof)]
                 (store/transaction! conn witness!
                   (fn [tx]
                     (when (and (< (clock) expires) (authorized? enrollment code) (store/enroll-key! tx registration))
                       (record-counter! tx (:id registration) count)
                       (store/audit! tx {:event :key/registered :key (:label registration)})
                       true)))))
        (do (reset! pending nil) "registered")
        "refused"))))

(defn revoke!
  ([conn key-id] (revoke! conn nil key-id))
  ([conn witness! key-id]
   (when (and (string? key-id) (re-matches #"[a-zA-Z0-9_-]{1,2048}" key-id))
     (store/transaction! conn witness!
       (fn [tx]
         (when (store/revoke-key! tx key-id)
           (store/audit! tx {:event :key/revoked})
           true))))))
