(ns isaac.vault.stream-http
  (:require [clojure.string :as str]
            [isaac.vault.call-http :as call-http]
            [isaac.vault.stream-redaction :as redact])
  (:import (java.io IOException InputStream)
           (java.net Proxy Socket URI)
           (org.apache.hc.client5.http.classic ExecChain ExecChain$Scope ExecChainHandler)
           (org.apache.hc.client5.http.classic.methods HttpUriRequestBase)
           (org.apache.hc.client5.http.config ConnectionConfig RequestConfig)
           (org.apache.hc.client5.http.impl ChainElement DefaultClientConnectionReuseStrategy)
           (org.apache.hc.client5.http.impl.classic CloseableHttpClient HttpClients)
           (org.apache.hc.client5.http.impl.io ManagedHttpClientConnectionFactory PoolingHttpClientConnectionManager
                                                          PoolingHttpClientConnectionManagerBuilder)
           (org.apache.hc.client5.http.impl.routing DefaultRoutePlanner)
           (org.apache.hc.client5.http.io DetachedSocketFactory)
           (org.apache.hc.client5.http.protocol HttpClientContext)
           (org.apache.hc.client5.http.ssl ClientTlsStrategyBuilder)
           (org.apache.hc.core5.http ClassicHttpRequest ClassicHttpResponse ConnectionReuseStrategy Header HttpHost)
           (org.apache.hc.core5.http.config Http1Config)
           (org.apache.hc.core5.http.io.entity BasicHttpEntity)
           (org.apache.hc.core5.io CloseMode)
           (org.apache.hc.core5.util Timeout TimeValue)))

(def EXCHANGE "vault.stream.exchange")

(defn- before-send []
  (reify ExecChainHandler
    (execute [_ request scope chain]
      (let [{:keys [target header value authorize! sent?]}
            (.getAttribute (.-clientContext ^ExecChain$Scope scope) EXCHANGE)]
        (when-not (and (= target (.getPath ^ClassicHttpRequest request)) (not @sent?) (authorize!))
          (throw (ex-info "call not authorized" {:refused true})))
        (.setHeader ^ClassicHttpRequest request ^String header ^Object value)
        (vreset! sent? true)
        (.proceed ^ExecChain chain request scope)))))

(defn open-pool [ssl silence-ms slots]
  (let [timeout (Timeout/ofMilliseconds silence-ms)
        connection (-> (ConnectionConfig/custom) (.setConnectTimeout timeout) (.setSocketTimeout timeout)
                       ;; Validate at lease, before authorization or any write. The pool replaces a dead
                       ;; idle socket here; no HTTP request is repeated, even on an ambiguous write error.
                       (.setValidateAfterInactivity TimeValue/ZERO_MILLISECONDS) .build)
        limits (-> (Http1Config/custom) (.setMaxHeaderCount 64) (.setMaxLineLength 8192) .build)
        factory (-> (ManagedHttpClientConnectionFactory/builder) (.http1Config limits) .build)
        manager (cond-> (-> (PoolingHttpClientConnectionManagerBuilder/create) (.setConnectionFactory factory)
                            (.setMaxConnTotal slots) (.setMaxConnPerRoute slots) (.setHappyEyeballsEnabled false)
                            (.setDefaultConnectionConfig connection)
                            (.setDetachedSocketFactory (reify DetachedSocketFactory
                                                         (create [_ _] (Socket. Proxy/NO_PROXY)))))
                  ssl (.setTlsSocketStrategy (-> (ClientTlsStrategyBuilder/create) (.setSslContext ssl) .buildClassic)))
        manager (.build manager)
        retired? (volatile! false)
        config (-> (RequestConfig/custom) (.setAuthenticationEnabled false) (.setProtocolUpgradeEnabled false)
                   (.setResponseTimeout timeout) (.setConnectionRequestTimeout timeout) .build)]
    {:manager manager :retired? retired?
     :client (-> (HttpClients/custom) (.setConnectionManager manager) (.setDefaultRequestConfig config)
                 (.setConnectionReuseStrategy
                   (reify ConnectionReuseStrategy
                     (keepAlive [_ request response context]
                       (and (not @retired?)
                            (.keepAlive DefaultClientConnectionReuseStrategy/INSTANCE request response context)))))
                 (.setRoutePlanner (DefaultRoutePlanner. nil))
                 .disableRedirectHandling .disableAutomaticRetries .disableContentCompression .disableCookieManagement
                 .disableDefaultUserAgent (.setTlsRequired true)
                 (.addExecInterceptorBefore (.name ChainElement/MAIN_TRANSPORT) "vault-stream-authorization" (before-send))
                 .build)}))

(defn retire-pool! [{:keys [^PoolingHttpClientConnectionManager manager retired?]}]
  (vreset! retired? true)
  (.closeIdle manager TimeValue/ZERO_MILLISECONDS))

(defn close-pool! [{:keys [^CloseableHttpClient client]}] (.close client CloseMode/IMMEDIATE))

(defn- response-headers [blank ^ClassicHttpResponse response]
  (into {} (keep (fn [name]
                   (let [fields (.getHeaders response name)]
                     (when (= 1 (alength fields))
                       (let [value (.getValue ^Header (aget fields 0))]
                         (when (and value (<= (count value) 1024) (re-matches #"[ -~]*" value))
                           [name (call-http/scrub blank value)]))))))
        ["Content-Type" "Retry-After"]))

(defn- copy-body! [^InputStream in nodes write! touch!]
  (let [buffer (byte-array redact/BUFFER_BYTES)
        stream (redact/stream nodes write!)]
    (loop []
      (let [n (.read in buffer)]
        (if (neg? n) (redact/finish! stream)
            (do (touch!) (redact/push! stream buffer n) (recur)))))))

(defn- encoded? [^ClassicHttpResponse response]
  (let [encodings (.getHeaders response "Content-Encoding")]
    (not (or (zero? (alength encodings))
             (and (= 1 (alength encodings)) (= "identity" (str/lower-case (.getValue ^Header (aget encodings 0)))))))))

(defn send!
  [^CloseableHttpClient client {:keys [pin header prefix]} {:keys [method target headers body length]}
   key {:keys [blank nodes]} {:keys [authorize! sent? install-cancel! start! write! finish! touch! reject-key!]}]
  (let [request (HttpUriRequestBase. ^String method (URI. (str pin target)))
        context (doto (HttpClientContext/create)
                  (.setAttribute EXCHANGE {:target target :header header :value (str prefix key)
                                          :authorize! authorize! :sent? sent?}))
        abort! #(.cancel request)]
    (install-cancel! abort!)
    (doseq [[name values] headers value values] (.addHeader request ^String name ^Object value))
    (.setHeader request "Accept-Encoding" "identity")
    (when body (.setEntity request (BasicHttpEntity. ^InputStream body (long length) nil)))
    (try
      (let [response (.executeOpen client (HttpHost/create ^String pin) request context)
            code (.getCode response)]
        (touch!)
        (try
          (when (= code 401) (reject-key!))
          (when (or (< code 200) (encoded? response)) (throw (IOException. "unsupported response")))
          (when-not (= (str code) (call-http/scrub blank code)) (throw (IOException. "unsupported status")))
          (let [entity (.getEntity response)]
            (start! code (response-headers blank response) (some? entity))
            (when entity (copy-body! (.getContent entity) nodes write! touch!))
            (finish!))
          (catch Exception e (abort!) (throw e))
          (finally (.close response))))
      (catch Exception e (abort!) (throw e)))))
