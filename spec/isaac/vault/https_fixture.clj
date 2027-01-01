(ns isaac.vault.https-fixture
  (:import (com.sun.net.httpserver HttpsConfigurator HttpsServer HttpHandler)
           (java.io Closeable)
           (java.net InetAddress InetSocketAddress)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.security KeyStore)
           (java.util.concurrent Executors)
           (javax.net.ssl KeyManagerFactory SSLContext TrustManagerFactory)))

(defn- contexts []
  (let [dir (Files/createTempDirectory "vault-https-" (make-array FileAttribute 0))
        path (.resolve dir "fixture.p12")
        password (char-array "fixture")]
    (try
      (let [command [(str (System/getProperty "java.home") "/bin/keytool") "-genkeypair" "-alias" "practice"
                     "-keyalg" "EC" "-dname" "CN=localhost" "-ext" "SAN=dns:localhost" "-validity" "2"
                     "-storetype" "PKCS12" "-keystore" (str path) "-storepass" "fixture"]
            tool (-> (ProcessBuilder. ^java.util.List command) (.redirectErrorStream true) .start)
            _ (.readAllBytes (.getInputStream tool))
            _ (when-not (zero? (.waitFor tool)) (throw (ex-info "fixture keytool failed" {})))
            keys (KeyStore/getInstance "PKCS12")
                   _ (with-open [in (Files/newInputStream path (make-array java.nio.file.OpenOption 0))] (.load keys in password))
            km (doto (KeyManagerFactory/getInstance (KeyManagerFactory/getDefaultAlgorithm)) (.init keys password))
            trust (doto (KeyStore/getInstance "PKCS12")
                    (.load nil nil)
                    (.setCertificateEntry "practice" (.getCertificate keys "practice")))
            tm (doto (TrustManagerFactory/getInstance (TrustManagerFactory/getDefaultAlgorithm)) (.init trust))]
        {:server (doto (SSLContext/getInstance "TLS") (.init (.getKeyManagers km) nil nil))
         :client (doto (SSLContext/getInstance "TLS") (.init nil (.getTrustManagers tm) nil))})
      (finally (Files/deleteIfExists path) (Files/deleteIfExists dir)))))

(def ^:private tls (delay (contexts)))
(defn trust [] (:client @tls))

(defn send! [exchange status headers body]
  (doseq [[field value] headers] (.add (.getResponseHeaders exchange) field value))
  (let [bytes (if (bytes? body) body (.getBytes ^String (or body "") StandardCharsets/UTF_8))]
    (.sendResponseHeaders exchange status (if (pos? (alength bytes)) (alength bytes) -1))
    (with-open [out (.getResponseBody exchange)] (.write out bytes))))

(defn start! [handle!]
  (let [server (HttpsServer/create (InetSocketAddress. (InetAddress/getByName "127.0.0.1") 0) 0)
        ;; The JDK 21 HTTPS server holds a monitor during blocking TLS reads.
        executor (Executors/newFixedThreadPool 40 (.factory (Thread/ofPlatform)))]
    (.setHttpsConfigurator server (HttpsConfigurator. (:server @tls)))
    (.setExecutor server executor)
    (.createContext server "/"
                    (reify HttpHandler
                      (handle [_ exchange]
                        (with-open [exchange exchange] (handle! exchange)))))
    (.start server)
    {:origin (str "https://localhost:" (.getPort (.getAddress server)))
     :service (reify Closeable (close [_] (.stop server 0) (.shutdownNow executor)))}))
