(ns isaac.vault.integrity
  (:import (java.nio.charset StandardCharsets)
           (java.security MessageDigest SecureRandom)
           (java.util Base64)
           (javax.crypto Mac)
           (javax.crypto.spec SecretKeySpec)))

(defn utf8 [^String s] (.getBytes s StandardCharsets/UTF_8))
(defn encode [^bytes b] (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) b))
(defn decode [^String s] (.decode (Base64/getUrlDecoder) s))

(defn encode-edn [value]
  (binding [*print-length* nil *print-level* nil *print-meta* false *print-namespace-maps* false]
    (pr-str value)))

(defn sha256 [^bytes b] (.digest (MessageDigest/getInstance "SHA-256") b))
(defn hash-edn [value] (encode (sha256 (utf8 (encode-edn value)))))

(defn nonce []
  (let [b (byte-array 32)]
    (.nextBytes (SecureRandom.) b)
    (encode b)))

(defn mac [^bytes key value]
  (let [mac (Mac/getInstance "HmacSHA256")]
    (.init mac (SecretKeySpec. key "HmacSHA256"))
    (encode (.doFinal mac (utf8 (encode-edn value))))))

(defn authentic? [key value tag]
  (and (string? tag) (MessageDigest/isEqual (utf8 (mac key value)) (utf8 tag))))
