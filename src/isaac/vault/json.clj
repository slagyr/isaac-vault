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
(def MAX_SESSION_BYTES (* 1024 1024))

(defn utf8-size [^String text] (alength (.getBytes text StandardCharsets/UTF_8)))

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

(defn read-utf8
  ([in] (read-utf8 in MAX_BODY_BYTES))
  ([^InputStream in limit]
   (let [data (.readNBytes in (inc limit))]
     (when (> (alength data) limit) (throw (ex-info "message too large" {})))
     (str (.decode (.newDecoder StandardCharsets/UTF_8) (ByteBuffer/wrap data))))))
