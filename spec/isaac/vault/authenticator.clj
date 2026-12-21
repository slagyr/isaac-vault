(ns isaac.vault.authenticator
  (:require [isaac.vault.integrity :as integrity])
  (:import (com.fasterxml.jackson.databind ObjectMapper)
           (com.upokecenter.cbor CBORObject)
           (java.net URI)
           (java.nio ByteBuffer)
           (java.security KeyPair KeyPairGenerator Signature)
           (java.security.interfaces ECPublicKey)
           (java.security.spec ECGenParameterSpec)))

(defn- coordinate [n]
  (let [source (.toByteArray n) size (alength source) b (byte-array 32)
        copied (min size 32)]
    (System/arraycopy source (- size copied) b (- 32 copied) copied)
    b))

(defn create [label]
  (let [^KeyPair pair (-> (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. "secp256r1")))
                         .generateKeyPair)
        point (.getW ^ECPublicKey (.getPublic pair))
        cose (doto (CBORObject/NewMap)
               (.Add 1 2) (.Add 3 -7) (.Add -1 1)
               (.Add -2 (coordinate (.getAffineX point))) (.Add -3 (coordinate (.getAffineY point))))]
    {:registration {:id (integrity/nonce) :user-handle (integrity/nonce)
                    :label label :cose (integrity/encode (.EncodeToBytes cose))}
     :private (.getPrivate pair)
     :counter (atom 0)}))

(defn assertion
  ([auth challenge origin] (assertion auth challenge origin (swap! (:counter auth) inc) 5))
  ([{:keys [registration private]} challenge origin count flags]
   (let [json (ObjectMapper.)
         client (.writeValueAsBytes json {"type" "webauthn.get" "challenge" challenge "origin" origin})
         data (-> (doto (ByteBuffer/allocate 37)
                    (.put (integrity/sha256 (integrity/utf8 (.getHost (URI. origin)))))
                    (.put (byte flags))
                    (.putInt (unchecked-int count)))
                  .array)
         sig (doto (Signature/getInstance "SHA256withECDSA")
               (.initSign private) (.update data) (.update (integrity/sha256 client)))]
     (.writeValueAsString json {"id" (:id registration) "type" "public-key" "clientExtensionResults" {}
                                "response" {"userHandle" (:user-handle registration)
                                            "clientDataJSON" (integrity/encode client)
                                            "authenticatorData" (integrity/encode data)
                                            "signature" (integrity/encode (.sign sig))}}))))

(defn attestation [{:keys [registration]} options origin]
  (let [credential (integrity/decode (:id registration))
        cose (integrity/decode (:cose registration))
        data (-> (doto (ByteBuffer/allocate (+ 55 (alength credential) (alength cose)))
                   (.put (integrity/sha256 (integrity/utf8 (.getHost (URI. origin)))))
                   (.put (byte 69)) ; user present, verified, and attested credential data
                   (.putInt 0)
                   (.put (byte-array 16))
                   (.putShort (short (alength credential)))
                   (.put credential)
                   (.put cose))
                 .array)
        object (doto (CBORObject/NewMap)
                 (.Add "fmt" "none")
                 (.Add "authData" data)
                 (.Add "attStmt" (CBORObject/NewMap)))
        json (ObjectMapper.)
        client (.writeValueAsBytes json {"type" "webauthn.create" "challenge" (get options "challenge") "origin" origin})]
    (.writeValueAsString json {"id" (:id registration) "type" "public-key" "clientExtensionResults" {}
                               "response" {"clientDataJSON" (integrity/encode client)
                                           "attestationObject" (integrity/encode (.EncodeToBytes object))}})))
