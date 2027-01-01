(ns isaac.vault.call
  (:require [clojure.string :as str]
            [isaac.vault.approval :as approval]
            [isaac.vault.json :as json])
  (:import (java.net URI URLDecoder)
           (java.nio.charset StandardCharsets)))

(def MAX_PATH_BYTES 4096)
(def MAX_REQUEST_BYTES 32768)
(def DEFAULT_CALLS_PER_MINUTE 60)
(def POLICY_FIELDS #{:tier :lease-seconds :pin :ref :header :prefix :allowed-calls :calls-per-minute :forward-headers})

(defn- method? [value]
  (and (string? value) (re-matches #"[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,31}" value) (not= "CONNECT" value)))

(defn- decoded [value]
  ;; URI does not treat '+' as space. Reject malformed UTF-8 rather than matching a repaired path.
  (URLDecoder/decode (str/replace value "+" "%2B") StandardCharsets/UTF_8))

(defn- unsafe-text? [text]
  (re-find #"[\\\p{Cc}\uFFFD]" text))

(defn- raw-path [target]
  (when (and (string? target) (<= (count target) MAX_PATH_BYTES) (re-matches #"/[\x21-\x7e]*" target)
             (not (str/starts-with? target "//")))
    (try
      (let [uri (URI. target)
            path (.getRawPath uri)
            clear (decoded path)]
        (when (and (not (.isAbsolute uri)) (nil? (.getRawAuthority uri)) (nil? (.getRawFragment uri))
                   (not (unsafe-text? (decoded target)))
                   ;; Escaped structural delimiters or a second layer of escaping make the path ambiguous.
                   (not (re-find #"(?i)%(?:2f|25|23|3f)" path))
                   (not (re-find #"(?:^|/)\.{1,2}(?:[/;]|$)" clear)))
          path))
      (catch Exception _ nil))))

(defn- json-body [body]
  (cond
    (nil? body) nil
    (and (string? body) (<= (json/utf8-size body) MAX_REQUEST_BYTES))
    (when-not (str/blank? body) (json/read-json body) body)
    (or (map? body) (vector? body))
    (let [text (json/write-json body)]
      (if (<= (json/utf8-size text) MAX_REQUEST_BYTES) text ::invalid))
    :else ::invalid))

(defn prepare-target [method target]
  (let [raw (raw-path target)]
    (cond
      (not (method? method)) {:error "invalid method"}
      (nil? raw) {:error "invalid path"}
      :else {:method method :target target :path raw})))

(defn prepare [{:keys [method path body]}]
  (let [target (prepare-target method path)]
    (if (:error target) target
        (let [text (try (json-body body) (catch Exception _ ::invalid))]
          (if (= ::invalid text) {:error "invalid body"}
              (assoc target :body text))))))

(defn allowed? [{:keys [allowed-calls]} {:keys [method path]}]
  (or (nil? allowed-calls) (some #{[method path]} allowed-calls)))

(def FORBIDDEN_HEADERS
  #{"host" "connection" "proxy-connection" "proxy-authorization" "proxy-authenticate" "keep-alive" "te"
    "transfer-encoding" "content-length" "content-type" "content-encoding" "accept" "expect" "trailer" "upgrade"
    "accept-encoding" "cookie" "origin" "set-cookie" "user-agent"})

(defn- key-header? [value]
  (and (string? value) (re-matches #"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}" value)
       (not (FORBIDDEN_HEADERS (str/lower-case value)))))

(defn header-name? [value] (and (string? value) (re-matches #"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}" value)))

(defn- forward-headers? [header fields]
  (and (vector? fields) (<= (count fields) 32) (every? key-header? fields)
       (let [names (map str/lower-case fields)]
         (and (apply distinct? (cons (str/lower-case header) names))
              (not-any? #{"authorization" "origin" "accept-encoding"} names)))))

(defn- call-rule? [rule]
  (and (vector? rule) (= 2 (count rule))
       (let [[method path] rule] (and (method? method) (string? path) (= path (raw-path path))))))

(defn policy? [{:keys [pin ref header prefix allowed-calls calls-per-minute forward-headers] :as policy}]
  (and (map? policy) (every? POLICY_FIELDS (keys policy))
       (approval/https-origin? pin) (string? ref) (not (str/blank? ref)) (key-header? header)
       (or (not (contains? policy :prefix)) (and (string? prefix) (re-matches #"[ -~]{0,128}" prefix)))
       (or (not (contains? policy :allowed-calls))
           (and (vector? allowed-calls) (<= (count allowed-calls) 256) (every? call-rule? allowed-calls)))
       (or (not (contains? policy :forward-headers)) (forward-headers? header forward-headers))
       (or (not (contains? policy :calls-per-minute))
           (and (pos-int? calls-per-minute) (<= calls-per-minute 10000)))))
