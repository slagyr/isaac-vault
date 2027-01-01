(ns isaac.vault.call-http
  (:require [clojure.string :as str]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (java.io InputStream IOException)
           (java.net Proxy Socket URI URLEncoder)
           (java.nio ByteBuffer CharBuffer)
           (java.nio.charset StandardCharsets)
           (java.util Arrays Base64 Locale)
           (java.util.concurrent Executors TimeUnit)
           (java.util.regex Pattern)
           (org.apache.hc.client5.http.classic ExecChain ExecChain$Scope ExecChainHandler)
           (org.apache.hc.client5.http.classic.methods HttpUriRequestBase)
           (org.apache.hc.client5.http.config ConnectionConfig RequestConfig)
           (org.apache.hc.client5.http.impl ChainElement)
           (org.apache.hc.client5.http.impl.classic HttpClients)
           (org.apache.hc.client5.http.impl.io ManagedHttpClientConnectionFactory PoolingHttpClientConnectionManagerBuilder)
           (org.apache.hc.client5.http.impl.routing DefaultRoutePlanner)
           (org.apache.hc.client5.http.io DetachedSocketFactory)
           (org.apache.hc.client5.http.ssl ClientTlsStrategyBuilder)
           (org.apache.hc.core5.http ClassicHttpRequest ClassicHttpResponse ContentType Header HttpHost)
           (org.apache.hc.core5.http.config Http1Config)
           (org.apache.hc.core5.http.io.entity ByteArrayEntity)
           (org.apache.hc.core5.io CloseMode)
           (org.apache.hc.core5.util Timeout)))

(def MAX_RESPONSE_BYTES 8192)
(def MAX_CONTENT_TYPE 1024)
(def DEFAULT_TIMEOUT_MS 8000)
(def UNKNOWN_OUTCOME {:error "call may have gone through"})

(defn- json-escape [text]
  (let [json (json/write-json text)] (subs json 1 (dec (count json)))))

(defn- url-escape [text]
  (-> (URLEncoder/encode text StandardCharsets/UTF_8)
      (str/replace "+" "%20") (str/replace "%7E" "~") (str/replace "*" "%2A")))

(defn- uri-component [text]
  (str/replace (url-escape text) #"%2[7-9A]|%21"
               {"%21" "!" "%27" "'" "%28" "(" "%29" ")" "%2A" "*"}))

(defn- variants [text]
  (let [bytes (integrity/utf8 text)
        url (url-escape text)
        html (str/escape text {\& "&amp;" \< "&lt;" \> "&gt;" \" "&quot;" \' "&#39;"})
        json (json-escape text)]
    [text url (url-escape url) (uri-component text) (uri-component (uri-component text))
     (str/replace url #"%2[7-9]" {"%27" "'" "%28" "(" "%29" ")"})
     (URLEncoder/encode text StandardCharsets/UTF_8)
     (apply str (map #(format "%%%02x" (bit-and % 255)) bytes))
     html (str/replace html "&#39;" "&apos;")
     (apply str (map #(format "&#%d;" (int %)) text))
     (apply str (map #(format "&#x%x;" (int %)) text))
     json (json-escape json)
     (str/escape json {\< "\\u003c" \> "\\u003e" \& "\\u0026" \' "\\u0027"})
     (apply str (map #(format "\\u%04x" (int %)) text))
     (.encodeToString (Base64/getEncoder) bytes) (.encodeToString (Base64/getUrlEncoder) bytes)]))

(defn key-forms [^String value]
  (->> [value (.toUpperCase value Locale/ROOT) (.toLowerCase value Locale/ROOT)]
       distinct (mapcat variants) (mapcat #(vector % (str/replace % #"=+$" "")))
       (remove empty?) distinct (sort-by count >)))

(defn redactor [value]
  (let [forms (key-forms value)]
    {:overlap (dec (count (first forms)))
     :pattern (Pattern/compile (str/join "|" (map #(Pattern/quote %) forms)) Pattern/CASE_INSENSITIVE)}))

(defn scrub [{:keys [pattern]} value]
  (when value (str/replace (str value) pattern #(apply str (repeat (count %) \space)))))

(defn- code [redact status]
  (when (= (str status) (scrub redact status)) status))

(defn- decode-prefix [^bytes bytes truncated?]
  (try
    (let [in (ByteBuffer/wrap bytes)
          out (CharBuffer/allocate (alength bytes))
          result (.decode (.newDecoder StandardCharsets/UTF_8) in out (not truncated?))]
      (when-not (.isError result) (str (.flip out))))
    (catch Exception _ nil)))

(defn- response-body [redact ^ClassicHttpResponse response]
  (if-let [entity (.getEntity response)]
    (let [^InputStream stream (.getContent entity)
          bytes (.readNBytes stream (+ MAX_RESPONSE_BYTES (:overlap redact) 1))
          truncated? (> (alength bytes) MAX_RESPONSE_BYTES)
          text (decode-prefix bytes (= (alength bytes) (+ MAX_RESPONSE_BYTES (:overlap redact) 1)))
          ;; Redact with lookahead before cutting so a match crossing the limit is blanked.
          ;; Keep the original character boundary: shrinking an earlier match must not pull in tail data.
          prefix (decode-prefix (Arrays/copyOf bytes (min MAX_RESPONSE_BYTES (alength bytes))) truncated?)
          body (when (and text prefix) (subs (scrub redact text) 0 (count prefix)))]
      (cond-> {:body (when (and body (not (re-find #"[\p{Cc}&&[^\t\r\n]]" body))) body)}
        truncated? (assoc :truncated true)))
    {:body ""}))

(defn- response! [redact ^ClassicHttpResponse response state reject-key!]
  (let [status (.getCode response)
        _ (when (and (= 401 status) reject-key!) (reject-key!))
        ^Header header (first (.getHeaders response "Content-Type"))
        value (when header (.getValue header))
        base {:code (if (= 401 status) status (code redact status))
              :content-type (when (and value (<= (count value) MAX_CONTENT_TYPE) (re-matches #"[ -~]*" value))
                              (scrub redact value))}]
    (swap! state assoc :answer (assoc base :body nil))
    (merge base (response-body redact response))))

(defn failure [{:keys [answer sent? error]}]
  (or answer error (if sent? UNKNOWN_OUTCOME {:error "call not sent"})))

(defn- before-send [target header value authorize! state]
  (reify ExecChainHandler
    (execute [_ request scope chain]
      (when-not (and (= target (.getPath ^ClassicHttpRequest request))
                     (not (:sent? @state))
                     (authorize!))
        (swap! state assoc :error {:error "call not authorized"})
        (throw (IOException. "call not authorized")))
      (.setHeader ^ClassicHttpRequest request ^String header ^Object value)
      (swap! state assoc :sent? true)
      (.proceed ^ExecChain chain request ^ExecChain$Scope scope))))

(defn- client [ssl target header value authorize! state timeout]
  (let [limits (-> (Http1Config/custom) (.setMaxHeaderCount 64) (.setMaxLineLength 8192) .build)
        factory (-> (ManagedHttpClientConnectionFactory/builder) (.http1Config limits) .build)
        connection (-> (ConnectionConfig/custom) (.setConnectTimeout timeout) (.setSocketTimeout timeout) .build)
        manager (cond-> (-> (PoolingHttpClientConnectionManagerBuilder/create) (.setConnectionFactory factory)
                            (.setDefaultConnectionConfig connection)
                            (.setDetachedSocketFactory (reify DetachedSocketFactory
                                                         (create [_ _] (Socket. Proxy/NO_PROXY)))))
                  ssl (.setTlsSocketStrategy (-> (ClientTlsStrategyBuilder/create) (.setSslContext ssl) .buildClassic)))
        config (-> (RequestConfig/custom) (.setAuthenticationEnabled false) (.setProtocolUpgradeEnabled false)
                   (.setResponseTimeout timeout) .build)]
    (-> (HttpClients/custom) (.setConnectionManager (.build manager)) (.setDefaultRequestConfig config)
        (.setRoutePlanner (DefaultRoutePlanner. nil))
        .disableRedirectHandling .disableAutomaticRetries .disableContentCompression .disableCookieManagement
        .disableDefaultUserAgent (.setTlsRequired true)
        (.addExecInterceptorBefore (.name ChainElement/MAIN_TRANSPORT) "vault-authorization"
                                   (before-send target header value authorize! state))
        .build)))

(defn send! [{:keys [pin header prefix ssl timeout-ms reject-key!] :or {timeout-ms DEFAULT_TIMEOUT_MS}}
             {:keys [method target body]} key authorize! state]
  (try
    (let [redact (redactor key)
          request (HttpUriRequestBase. ^String method (URI. ^String (str pin target)))
          timer (Executors/newSingleThreadScheduledExecutor (.factory (Thread/ofVirtual)))]
      (try
        (.schedule timer ^Runnable #(.cancel request) (long timeout-ms) TimeUnit/MILLISECONDS)
        (.setHeader request "Accept" "*/*")
        (when body (.setEntity request (ByteArrayEntity. (integrity/utf8 body) ContentType/APPLICATION_JSON)))
        (let [client (client ssl target header (str prefix key) authorize! state (Timeout/ofMilliseconds timeout-ms))]
          (try
            ;; Do not drain an oversized response on close. Closing its connection aborts any unread body.
            (let [response (.executeOpen client (HttpHost/create ^String pin) request nil)]
              (response! redact response state reject-key!))
            (finally (.close client CloseMode/IMMEDIATE))))
        (finally (.shutdownNow timer))))
    (catch Exception _ (failure @state))))
