(ns isaac.vault.daemon
  (:require [clojure.java.io :as io]
            [isaac.vault.admin :as admin]
            [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer)
           (java.io ByteArrayInputStream ByteArrayOutputStream Closeable InputStream)
           (java.net URI InetAddress InetSocketAddress StandardProtocolFamily UnixDomainSocketAddress)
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

(defn- serve-peer! [channel user handler timer]
  (when (same-user? channel user)
    (let [expiry (.schedule timer ^Runnable #(.close ^SocketChannel channel) READ_TIMEOUT_SECONDS TimeUnit/SECONDS)
          in (java.io.BufferedInputStream. (Channels/newInputStream channel))
          message (try (read-frame in) (catch Exception _ nil) (finally (.cancel expiry false)))
          response (if (nil? message) api/INVALID (handler message))]
      (.write (Channels/newOutputStream channel) (integrity/utf8 (str (json/write-json response) "\n"))))))

(defn- admin-reply [broker message]
  (try
    (let [{:strs [op id] :as body} (json/read-json message)]
      (if (and (= #{"op" "id"} (set (keys body))) (= "revoke-key" op) (admin/key-id? id))
        {:ok (boolean (enrollment/revoke! (:conn broker) (:witness! broker) id))}
        api/INVALID))
    (catch Exception _ api/UNAVAILABLE)))

(defn- socket-loop! [^ServerSocketChannel listener user handler workers timer]
  (let [slots (Semaphore. MAX_AGENT_CONNECTIONS)]
    (while (.isOpen listener)
      (when-let [channel (try (.accept listener) (catch java.nio.channels.AsynchronousCloseException _ nil))]
        (if-not (.tryAcquire slots)
          (.close channel)
          (try
            (.execute workers
                      (fn []
                        (try
                          (with-open [peer channel] (serve-peer! peer user handler timer))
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

(defn enrollment-page [origin authority method path]
  (when (and (= "GET" method) (= (.getAuthority (URI. origin)) authority))
    (when-let [[resource content-type] (case path
                                        "/enroll" ["enroll.html" "text/html; charset=utf-8"]
                                        "/enroll.js" ["enroll.js" "text/javascript; charset=utf-8"]
                                        nil)]
      [200 {"Content-Type" content-type "Cache-Control" "no-store" "X-Content-Type-Options" "nosniff"
            "Content-Security-Policy" "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            "Referrer-Policy" "no-referrer"}
       (slurp (io/resource (str "isaac/vault/" resource)) :encoding "UTF-8")])))

(defn- client-handler [broker origin]
  (reify HttpHandler
    (handle [_ exchange]
      (with-open [exchange exchange]
        (let [[status headers body]
              (or (when (:enrollment broker)
                    (enrollment-page origin (.getFirst (.getRequestHeaders exchange) "Host")
                                     (.getRequestMethod exchange) (.getRawPath (.getRequestURI exchange))))
                  (let [[status body] (client-reply broker origin exchange)]
                    [status {"Content-Type" "application/json; charset=utf-8" "Cache-Control" "no-store"
                             "X-Content-Type-Options" "nosniff"} (json/write-json body)]))
              bytes (integrity/utf8 body)
              out (.getResponseHeaders exchange)]
          (doseq [[k v] headers] (.set out k v))
          (.sendResponseHeaders exchange status (alength bytes))
          (.write (.getResponseBody exchange) bytes))))))

(defrecord Daemon [broker listeners sockets http client-address workers timer acceptors closed?]
  Closeable
  (close [_]
    (when (compare-and-set! closed? false true)
      (try
        (doseq [listener listeners] (.close ^ServerSocketChannel listener))
        (.stop ^HttpServer http 0)
        (.shutdownNow workers)
        (.shutdownNow timer)
        (doseq [acceptor acceptors] (.join ^Thread acceptor 1000))
        (.awaitTermination workers 5 TimeUnit/SECONDS)
        (finally
          (try (.close ^Closeable broker)
               (finally (doseq [socket sockets] (Files/deleteIfExists socket)))))))))

(defn- set-socket-mode! [socket group]
  (when group
    (let [lookup (.getUserPrincipalLookupService (.getFileSystem socket))]
      (.setGroup (Files/getFileAttributeView socket PosixFileAttributeView NO-FOLLOW)
                 (.lookupPrincipalByGroupName lookup group))))
  (Files/setPosixFilePermissions socket (PosixFilePermissions/fromString (if group "rw-rw----" "rw-------"))))

(defn- bind! [socket cleanup]
  (let [listener (ServerSocketChannel/open StandardProtocolFamily/UNIX)]
    (swap! cleanup conj #(.close listener))
    (.bind listener (UnixDomainSocketAddress/of socket))
    (swap! cleanup conj #(Files/deleteIfExists socket))
    listener))

(defn- allow-agent! [socket user]
  (let [p (.start (doto (ProcessBuilder. ^java.util.List ["/bin/chmod" "+a" (str "user:" user " allow write") (str socket)])
                    (.redirectError java.lang.ProcessBuilder$Redirect/DISCARD)
                    (.redirectOutput java.lang.ProcessBuilder$Redirect/DISCARD)))]
    (when-not (zero? (.waitFor p)) (throw (ex-info "could not set socket ACL" {})))))

(defn start!
  "Starts a peer-checked Unix socket and a loopback HTTP listener behind a TLS relay."
  [{:keys [socket-path socket-group socket-agent-acl? admin-socket-path agent-user client-port approval-origin] :as config}]
  (when-not (and (string? agent-user) (not-empty agent-user) (int? client-port) (<= 0 client-port 65535))
    (throw (ex-info "invalid listener configuration" {})))
  (let [socket (socket-path! socket-path)
        admin-socket (some-> admin-socket-path socket-path!)
        broker (broker/open! (update config :db-path database-path!))
        cleanup (atom [#(.close ^Closeable broker)])]
    (try
      (let [listener (bind! socket cleanup)
            _ (set-socket-mode! socket socket-group)
            _ (when socket-agent-acl? (allow-agent! socket agent-user))
            http (HttpServer/create (InetSocketAddress. (InetAddress/getByName "127.0.0.1") (int client-port)) 16)
            _ (swap! cleanup conj #(.stop http 0))
            workers (Executors/newVirtualThreadPerTaskExecutor)
            _ (swap! cleanup conj #(.shutdownNow workers))
            timer (doto (java.util.concurrent.ScheduledThreadPoolExecutor. 1) (.setRemoveOnCancelPolicy true))
            _ (swap! cleanup conj #(.shutdownNow timer))]
        (.createContext http "/" (client-handler broker approval-origin))
        (.setExecutor http workers)
        (.start http)
        (let [admin-listener (when admin-socket (bind! admin-socket cleanup))
              _ (when admin-socket (set-socket-mode! admin-socket nil))
              acceptors (cond-> [(Thread/startVirtualThread #(socket-loop! listener agent-user (partial api/agent broker) workers timer))]
                          admin-listener (conj (Thread/startVirtualThread
                                                 #(socket-loop! admin-listener "root" (partial admin-reply broker) workers timer))))]
          (->Daemon broker (remove nil? [listener admin-listener]) (remove nil? [socket admin-socket])
                    http (.getAddress http) workers timer acceptors (atom false))))
      (catch Exception e
        (doseq [f (rseq @cleanup)] (try (f) (catch Exception _ nil)))
        (throw e)))))
