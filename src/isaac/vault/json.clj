(ns isaac.vault.json
  (:import (com.fasterxml.jackson.core JsonParser$Feature)
           (com.fasterxml.jackson.databind DeserializationFeature ObjectMapper)
           (java.io InputStream)
           (java.nio ByteBuffer)
           (java.nio.charset StandardCharsets)))

(def MAPPER
  (doto (ObjectMapper.)
    (.configure JsonParser$Feature/STRICT_DUPLICATE_DETECTION true)
    (.configure DeserializationFeature/FAIL_ON_TRAILING_TOKENS true)))

(def MAX_BODY_BYTES 65536)

(defn- ->clj [x]
  (cond
    (instance? java.util.Map x) (into {} (map (fn [[k v]] [k (->clj v)])) x)
    (instance? java.util.List x) (mapv ->clj x)
    :else x))

(defn read-json [^String s] (->clj (.readValue MAPPER s Object)))

(defn- ->wire [x]
  (cond
    (map? x) (into {} (map (fn [[k v]] [(if (keyword? k) (name k) k) (->wire v)])) x)
    (sequential? x) (mapv ->wire x)
    :else x))

(defn write-json [x] (.writeValueAsString MAPPER (->wire x)))

(defn read-utf8 [^InputStream in]
  (let [data (.readNBytes in (inc MAX_BODY_BYTES))]
    (when (> (alength data) MAX_BODY_BYTES) (throw (ex-info "message too large" {})))
    (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap data)))))
