(ns isaac.vault.approval
  (:require [clojure.string :as str]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (com.yubico.webauthn AssertionRequest AssertionResult CredentialRepository FinishAssertionOptions
                                 RegisteredCredential RelyingParty)
           (com.yubico.webauthn.data AuthenticatorAssertionResponse ByteArray PublicKeyCredential
                                      PublicKeyCredentialDescriptor PublicKeyCredentialRequestOptions
                                      RelyingPartyIdentity UserVerificationRequirement)
           (java.net URI)
           (java.time Duration)
           (java.util Optional Set)))

(defn https-origin? [origin]
  (try
    (let [uri (URI. origin)]
      (and (= "https" (.getScheme uri)) (some? (.getHost uri))
           (or (= -1 (.getPort uri)) (<= 1 (.getPort uri) 65535))
           (= origin (str "https://" (.getHost uri) (when (pos? (.getPort uri)) (str ":" (.getPort uri)))))))
    (catch Exception _ false)))

(defn challenge [{:keys [id action params nonce expires origin policy length]}]
  (integrity/hash-edn (cond-> ["isaac-vault/approval/v1" id action (into (sorted-map) params) nonce expires origin
                              (mapv #(get policy %) [:tier :lease-seconds :ref :pin])]
                       (= "call" action) (conj (mapv #(get policy %) [:header :prefix :allowed-calls :calls-per-minute]))
                       (and (= "call" action) (contains? policy :forward-headers)) (conj (:forward-headers policy))
                       (some? length) (conj ["length" length]))))

(defn duration-text [seconds]
  (let [duration (Duration/ofSeconds seconds)
        parts [[(.toDays duration) "day"] [(.toHoursPart duration) "hour"]
               [(.toMinutesPart duration) "minute"] [(.toSecondsPart duration) "second"]]]
    (str/join ", " (for [[n unit] parts :when (pos? n)]
                     (str n " " unit (when (> n 1) "s"))))))

(defn passkey-duration [{:keys [tier lease-seconds]}]
  (case tier
    :per-use "Passkey approval is for this request only."
    :standing "Passkey approval lasts until revoked."
    :lease (str "Passkey approval lasts " (duration-text lease-seconds) ".")))

(defn- bytes-url [s] (ByteArray/fromBase64Url s))

(defn- registered [{:keys [id user-handle cose]} count]
  (-> (RegisteredCredential/builder)
      (.credentialId (bytes-url id))
      (.userHandle (bytes-url user-handle))
      (.publicKeyCose (bytes-url cose))
      (.signatureCount count)
      .build))

(defn verifier [origin registrations]
  (when-not (https-origin? origin) (throw (ex-info "invalid approval origin" {})))
  (let [entries (into {} (map (juxt (comp bytes-url :id) identity)) registrations)]
    (when-not (= (count entries) (count registrations)) (throw (ex-info "duplicate credential" {})))
    (doseq [{:keys [label] :as reg} registrations]
      (when-not (and (string? label) (re-matches #"[a-zA-Z0-9_-]{1,64}" label))
        (throw (ex-info "invalid credential label" {})))
      (.getParsedPublicKey ^RegisteredCredential (registered reg 0)))
    {:origin origin :rp-id (.getHost (URI. origin)) :entries entries}))

(defn- descriptor [id] (-> (PublicKeyCredentialDescriptor/builder) (.id id) .build))

(defn- options [{:keys [rp-id entries]} challenge]
  (-> (PublicKeyCredentialRequestOptions/builder)
      (.challenge (bytes-url challenge))
      (.rpId rp-id)
      (.allowCredentials (mapv descriptor (keys entries)))
      (.userVerification UserVerificationRequirement/REQUIRED)
      .build))

(defn options-json [verifier challenge]
  (.toCredentialsGetJson (options verifier challenge)))

(defn- relying-party [{:keys [rp-id origin]} registration count]
  (let [{:keys [id label user-handle]} registration
        credential (registered registration count)
        credential-id (bytes-url id)
        handle (bytes-url user-handle)
        repository (reify CredentialRepository
                     (getCredentialIdsForUsername [_ name] (if (= label name) (Set/of (descriptor credential-id)) #{}))
                     (getUserHandleForUsername [_ name] (Optional/ofNullable (when (= label name) handle)))
                     (getUsernameForUserHandle [_ value] (Optional/ofNullable (when (= value handle) label)))
                     (lookup [_ cid uid] (Optional/ofNullable (when (and (= cid credential-id) (= uid handle)) credential)))
                     (lookupAll [_ cid] (if (= cid credential-id) (Set/of credential) #{})))]
    (-> (RelyingParty/builder)
        (.identity (-> (RelyingPartyIdentity/builder) (.id rp-id) (.name "Isaac Vault") .build))
        (.credentialRepository repository)
        (.origins (Set/of origin))
        ;; The signed count is checked after full verification below so refusal has a stable reason.
        (.validateSignatureCounter false)
        .build)))

(defn- same-context? [^AuthenticatorAssertionResponse response]
  (let [data (.readTree json/MAPPER (.getBytes (.getClientDataJSON response)))
        cross (.get data "crossOrigin")]
    (and (or (nil? cross) (and (.isBoolean cross) (not (.booleanValue cross))))
         (not (.has data "topOrigin")))))

(defn verify
  "Verifies an assertion against server-owned options. prior-count takes the registered credential ID.
   Historical verification passes the authenticated counter snapshot from the original approval."
  [{:keys [entries origin] :as verifier} challenge proof prior-count]
  (try
    (let [credential (PublicKeyCredential/parseAssertionResponseJson proof)
          registration (get entries (.getId credential))
          ^AuthenticatorAssertionResponse response (.getResponse credential)
          data (.getClientData response)]
      (cond
        (nil? registration) {:reason "unknown-key"}
        (or (not= origin (.getOrigin data)) (not (same-context? response))) {:reason "bad-origin"}
        (not= (bytes-url challenge) (.getChallenge data)) {:reason "bad-challenge"}
        :else
        (let [count (if (fn? prior-count) (prior-count (:id registration)) prior-count)
              request (-> (AssertionRequest/builder)
                          (.publicKeyCredentialRequestOptions (options verifier challenge))
                          (.username ^String (:label registration))
                          .build)
              assertion (-> (FinishAssertionOptions/builder) (.request request) (.response credential) .build)
              result (.finishAssertion (relying-party verifier registration count) assertion)]
          (cond
            (not (and (.isSuccess result) (.isUserVerified result))) {:reason "bad-assertion"}
            (not (.isSignatureCounterValid result)) {:reason "bad-counter"}
            :else {:credential (:id registration) :label (:label registration)
                   :prior-count count :count (.getSignatureCount result)}))))
    (catch Exception _ {:reason "bad-assertion"})))
