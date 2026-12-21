(ns isaac.vault.daemon
  (:require [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer)
           (java.io ByteArrayInputStream ByteArrayOutputStream Closeable InputStream)
           (java.net InetAddress InetSocketAddress StandardProtocolFamily UnixDomainSocketAddress)
           (java.nio.channels Channels ServerSocketChannel SocketChannel)
           (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute PosixFileAttributeView PosixFilePermissions)
           (java.util.concurrent Executors RejectedExecutionException Semaphore TimeUnit)
           (jdk.net ExtendedSocketOptions UnixDomainPrincipal)))

(def NO-FOLLOW (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
(def READ_TIMEOUT_SECONDS 5)
(def MAX_AGENT_CONNECTIONS 32)

(defn- path ^Path [^String value] (.normalize (.toAbsolutePath (Path/of value (make-array String 0)))))

(defn- broker-owned? [p]
  (= (System/getProperty "user.name") (.getName (Files/getOwner p NO-FOLLOW))))

(defn- socket-path! [value]
  (let [file (path value) parent (.getParent file)
        permissions (Files/getPosixFilePermissions parent NO-FOLLOW)
        write-others (PosixFilePermissions/fromString "----w--w-")]
    (when (or (not (Files/isDirectory parent NO-FOLLOW)) (not (broker-owned? parent))
              (some #(.contains permissions %) write-others) (Files/exists file NO-FOLLOW))
      (throw (ex-info "unsafe or occupied agent socket path" {})))
    file))

(defn- database-path! [value]
  (let [file (path value) parent (.getParent file)]
    (when-not (and (Files/isDirectory parent NO-FOLLOW) (broker-owned? parent)
                   (= (PosixFilePermissions/fromString "rwx------") (Files/getPosixFilePermissions parent NO-FOLLOW)))
      (throw (ex-info "database must be in a private broker-owned directory" {})))
    (when (and (Files/exists file NO-FOLLOW)
               (not (and (Files/isRegularFile file NO-FOLLOW) (broker-owned? file))))
      (throw (ex-info "unsafe database path" {})))
    (str file)))

(defn- same-user? [^SocketChannel channel agent-user]
  (let [^UnixDomainPrincipal peer (.getOption channel ExtendedSocketOptions/SO_PEERCRED)]
    (= agent-user (.getName (.user peer)))))

(defn- read-frame [^InputStream in]
  (let [out (ByteArrayOutputStream.)]
    (loop [remaining json/MAX_BODY_BYTES]
      (let [b (.read in)]
        (cond
          (= 10 b) (json/read-utf8 (ByteArrayInputStream. (.toByteArray out)))
          (or (= -1 b) (zero? remaining)) nil
          :else (do (.write out b) (recur (dec remaining))))))))

(defn- serve-agent! [channel agent-user broker timer]
  (when (same-user? channel agent-user)
    (let [expiry (.schedule timer ^Runnable #(.close ^SocketChannel channel) READ_TIMEOUT_SECONDS TimeUnit/SECONDS)
          in (java.io.BufferedInputStream. (Channels/newInputStream channel))
          message (try (read-frame in) (catch Exception _ nil) (finally (.cancel expiry false)))
          response (if (nil? message) api/INVALID (api/agent broker message))]
      (.write (Channels/newOutputStream channel) (integrity/utf8 (str (json/write-json response) "\n"))))))

(defn- socket-loop! [^ServerSocketChannel listener agent-user broker workers timer]
  (let [slots (Semaphore. MAX_AGENT_CONNECTIONS)]
    (while (.isOpen listener)
      (when-let [channel (try (.accept listener) (catch java.nio.channels.AsynchronousCloseException _ nil))]
        (if-not (.tryAcquire slots)
          (.close channel)
          (try
            (.execute workers
                      (fn []
                        (try
                          (with-open [peer channel] (serve-agent! peer agent-user broker timer))
                          (catch Exception _ nil)
                          (finally (.release slots)))))
            (catch RejectedExecutionException _ (.close channel) (.release slots))))))))

(defn- client-reply [broker approval-origin ^HttpExchange exchange]
  (let [method (.getRequestMethod exchange)
        path (.getRawPath (.getRequestURI exchange))
        origin (.getFirst (.getRequestHeaders exchange) "Origin")
        registration? (and (:enrollment broker) (api/REGISTER_PATHS path))]
    (if (and (or registration? origin) (not= origin approval-origin))
      [403 {:status "refused"}]
      (try
        (let [proof (when (and (= method "POST") (or registration? (.startsWith path "/approve/")))
                      (json/read-utf8 (.getRequestBody exchange)))]
          (if registration? (api/registration broker method path proof) (api/client broker method path proof)))
        (catch Exception _ [400 api/INVALID])))))

(defn- client-handler [broker origin]
  (reify HttpHandler
    (handle [_ exchange]
      (with-open [exchange exchange]
        (let [[status body] (client-reply broker origin exchange)
              bytes (integrity/utf8 (json/write-json body))
              headers (.getResponseHeaders exchange)]
          (.set headers "Content-Type" "application/json; charset=utf-8")
          (.set headers "Cache-Control" "no-store")
          (.set headers "X-Content-Type-Options" "nosniff")
          (.sendResponseHeaders exchange status (alength bytes))
          (.write (.getResponseBody exchange) bytes))))))

(defrecord Daemon [broker listener socket http client-address workers timer acceptor closed?]
  Closeable
  (close [_]
    (when (compare-and-set! closed? false true)
      (try
        (.close ^ServerSocketChannel listener)
        (.stop ^HttpServer http 0)
        (.shutdownNow workers)
        (.shutdownNow timer)
        (.join ^Thread acceptor 1000)
        (.awaitTermination workers 5 TimeUnit/SECONDS)
        (finally
          (try (.close ^Closeable broker)
               (finally (Files/deleteIfExists socket))))))))

(defn- set-socket-mode! [socket group]
  (when group
    (let [lookup (.getUserPrincipalLookupService (.getFileSystem socket))]
      (.setGroup (Files/getFileAttributeView socket PosixFileAttributeView NO-FOLLOW)
                 (.lookupPrincipalByGroupName lookup group))))
  (Files/setPosixFilePermissions socket (PosixFilePermissions/fromString (if group "rw-rw----" "rw-------"))))

(defn start!
  "Starts the broker on a configured Unix socket and a loopback HTTP listener behind a TLS relay.
   The socket parent must be broker-owned and must not be writable by other users."
  [{:keys [socket-path socket-group agent-user client-port approval-origin] :as config}]
  (when-not (and (string? agent-user) (not-empty agent-user) (int? client-port) (<= 0 client-port 65535))
    (throw (ex-info "invalid listener configuration" {})))
  (let [socket (socket-path! socket-path)
        broker (broker/open! (update config :db-path database-path!))
        cleanup (atom [#(.close ^Closeable broker)])]
    (try
      (let [listener (ServerSocketChannel/open StandardProtocolFamily/UNIX)
            _ (swap! cleanup conj #(.close listener))
            _ (.bind listener (UnixDomainSocketAddress/of socket))
            _ (swap! cleanup conj #(Files/deleteIfExists socket))
            _ (set-socket-mode! socket socket-group)
            http (HttpServer/create (InetSocketAddress. (InetAddress/getByName "127.0.0.1") (int client-port)) 16)
            _ (swap! cleanup conj #(.stop http 0))
            workers (Executors/newVirtualThreadPerTaskExecutor)
            _ (swap! cleanup conj #(.shutdownNow workers))
            timer (doto (java.util.concurrent.ScheduledThreadPoolExecutor. 1) (.setRemoveOnCancelPolicy true))
            _ (swap! cleanup conj #(.shutdownNow timer))
            acceptor (Thread/ofVirtual)]
        (.createContext http "/" (client-handler broker approval-origin))
        (.setExecutor http workers)
        (.start http)
        (->Daemon broker listener socket http (.getAddress http) workers timer
                  (.start acceptor #(socket-loop! listener agent-user broker workers timer)) (atom false)))
      (catch Exception e
        (doseq [f (rseq @cleanup)] (try (f) (catch Exception _ nil)))
        (throw e)))))
