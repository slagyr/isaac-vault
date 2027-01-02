(ns isaac.vault.daemon
  (:require [clojure.java.io :as io]
            [isaac.vault.admin :as admin]
            [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.local-address :as local]
            [isaac.vault.page :as page]
            [isaac.vault.request :as request]
            [isaac.vault.terminal :as terminal])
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

(defn- allowed-peer? [^SocketChannel channel users]
  (let [^UnixDomainPrincipal peer (.getOption channel ExtendedSocketOptions/SO_PEERCRED)]
    (contains? users (.getName (.user peer)))))

(defn- read-frame [^InputStream in]
  (let [out (ByteArrayOutputStream.)]
    (loop [remaining json/MAX_BODY_BYTES]
      (let [b (.read in)]
        (cond
          (= 10 b) (json/read-utf8 (ByteArrayInputStream. (.toByteArray out)))
          (or (= -1 b) (zero? remaining)) nil
          :else (do (.write out b) (recur (dec remaining))))))))

(defn- serve-peer! [channel users handler timer]
  (when (allowed-peer? channel users)
    (let [expiry (.schedule timer ^Runnable #(.close ^SocketChannel channel) READ_TIMEOUT_SECONDS TimeUnit/SECONDS)
          in (java.io.BufferedInputStream. (Channels/newInputStream channel))
          message (try (read-frame in) (catch Exception _ nil) (finally (.cancel expiry false)))
          response (if (nil? message) api/INVALID (handler message))]
      (.write (Channels/newOutputStream channel) (integrity/utf8 (str (json/write-json response) "\n"))))))

(defn admin-reply
  "Handles requests from the root-only admin socket, after peer verification."
  [broker passphrase-file message]
  (try
    (let [{:strs [op id passphrase code-hash] :as body} (json/read-json message)
          fields (set (keys body))]
      (cond
        (and (= #{"op" "code-hash"} fields) (= "add-key" op))
        (enrollment/backup-result! (when (:setup-enrollment? broker) (:registration-ceremony broker)) code-hash)

        (and (= #{"op" "id"} fields) (= "revoke-key" op) (admin/key-id? id))
        {:ok (boolean (broker/revoke-key! broker id))}

        (and (= #{"op" "passphrase"} fields) (= "set-passphrase" op)
             passphrase-file (terminal/valid-passphrase? passphrase))
        {:ok (locking (:lock broker) (terminal/set-passphrase! passphrase-file passphrase))}

        :else api/INVALID))
    (catch Exception _ api/UNAVAILABLE)))

(defn terminal-reply [broker passphrase-file message]
  (try
    (let [{:strs [op id passphrase] :as body} (json/read-json message)
          fields (set (keys body))]
      (cond
        (not (request/id? id)) api/INVALID
        (and (= "pending" op) (= #{"op" "id"} fields))
        (broker/terminal-prompt broker id)

        (and (= "approve" op) (= #{"op" "id" "passphrase"} fields) (string? passphrase))
        {:status (broker/approve-terminal! broker id #(terminal/matches? passphrase-file passphrase))}

        :else api/INVALID))
    (catch Exception _ api/UNAVAILABLE)))

(defn- socket-loop! [^ServerSocketChannel listener users handler workers timer max-connections]
  (let [slots (Semaphore. max-connections)]
    (while (.isOpen listener)
      (when-let [channel (try (.accept listener) (catch java.nio.channels.ClosedChannelException _ nil))]
        (if-not (.tryAcquire slots)
          (.close channel)
          (try
            (.execute workers
                      (fn []
                        (try
                          (with-open [peer channel] (serve-peer! peer users handler timer))
                          (catch Exception _ nil)
                          (finally (.release slots)))))
            (catch RejectedExecutionException _ (.close channel) (.release slots))))))))

(defn- refuse-origin! [broker method path]
  (when (= "POST" method)
    (let [[_ operation id] (re-matches #"/(approve|deny|end)/([^/]+)" path)]
      (when (request/id? id)
        (try (broker/record-http-origin-refusal! broker operation id)
             (catch Exception _ ;; An audit failure must not change the refusal or log request data.
               (.println System/err "{\"event\":\"audit/origin-refusal-write-failed\"}"))))))
  [403 {:status "refused"}])

(defn- client-reply [broker approval-origin method path hosts origins read-proof!]
  (let [registration? (api/REGISTER_PATHS path)
        devices? (api/DEVICE_PATHS path)
        same-origin-post? (and (= "POST" method)
                               (or registration? devices? (.startsWith path "/end/") (.startsWith path "/challenge/")))]
    (if (or (and (or same-origin-post? (seq origins)) (not= [approval-origin] (vec origins)))
            (and same-origin-post? (not= [(.getAuthority (URI. approval-origin))] (vec hosts))))
      (refuse-origin! broker method path)
      (try
        (let [proof (when (and (= method "POST") (or registration? devices? (.startsWith path "/approve/")
                                                                                (.startsWith path "/challenge/")))
                      (read-proof!))]
          (cond registration? (api/registration broker method path proof)
                devices? (api/devices broker method path proof)
                :else (api/client broker method path proof)))
        (catch Exception _ [400 api/INVALID])))))

(defn enrollment-page
  ([origin authority method path] (enrollment-page nil origin authority method path))
  ([broker origin authority method path]
   (when (and (= "GET" method) (= (.getAuthority (URI. origin)) authority))
     (when-let [[body content-type] (case path
                                    "/enroll" [(page/enrollment broker) "text/html; charset=utf-8"]
                                    "/enroll.js" [(slurp (io/resource "isaac/vault/enroll.js") :encoding "UTF-8")
                                                  "text/javascript; charset=utf-8"]
                                    nil)]
       [200 {"Content-Type" content-type "Cache-Control" "no-store" "X-Content-Type-Options" "nosniff"
             "Content-Security-Policy" "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
             "Referrer-Policy" "no-referrer"} body]))))

(defn client-response [broker origin method path headers read-proof!]
  (let [hosts (get headers "Host")
        origins (get headers "Origin")]
    (if (page/approval-route? path)
      (page/response broker origin method path hosts origins)
      (or (when (and (:registration-ceremony broker) (= 1 (count hosts)))
            (enrollment-page broker origin (first hosts) method path))
          (let [[status body] (client-reply broker origin method path hosts origins read-proof!)]
            [status {"Content-Type" "application/json; charset=utf-8" "Cache-Control" "no-store"
                     "X-Content-Type-Options" "nosniff"} (json/write-json body)])))))

(defn- client-handler [broker origin]
  (reify HttpHandler
    (handle [_ exchange]
      (with-open [exchange exchange]
        (let [[status headers body] (client-response broker origin (.getRequestMethod exchange)
                                      (.getRawPath (.getRequestURI exchange)) (.getRequestHeaders exchange)
                                      #(json/read-utf8 (.getRequestBody exchange)))
              bytes (integrity/utf8 body)
              out (.getResponseHeaders exchange)]
          (doseq [[k v] headers] (.set out k v))
          (.sendResponseHeaders exchange status (alength bytes))
          (.write (.getResponseBody exchange) bytes))))))

(defrecord Daemon [broker listeners sockets http client-address workers timer acceptors closed? local-listener]
  Closeable
  (close [_]
    (when (compare-and-set! closed? false true)
      (try
        (when local-listener (.close ^Closeable local-listener))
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

(defn- allow-user! [socket user]
  (let [p (.start (doto (ProcessBuilder. ^java.util.List ["/bin/chmod" "+a" (str "user:" user " allow write") (str socket)])
                    (.redirectError java.lang.ProcessBuilder$Redirect/DISCARD)
                    (.redirectOutput java.lang.ProcessBuilder$Redirect/DISCARD)))]
    (when-not (zero? (.waitFor p)) (throw (ex-info "could not set socket ACL" {})))))

(defn start!
  "Starts a peer-checked Unix socket and a loopback HTTP listener behind a TLS relay."
  [{:keys [socket-path socket-group socket-agent-acl? admin-socket-path agent-user client-port approval-origin
           terminal-socket-path approver-user terminal-approver-acl? local-address] :as config}]
  (when-not (and (string? agent-user) (not-empty agent-user) (int? client-port) (<= 0 client-port 65535)
                 (or (not (contains? config :local-address)) (local/valid? local-address))
                 (or (nil? terminal-socket-path) (not= "root" agent-user))
                 (or (nil? approver-user) (and (string? approver-user) (not-empty approver-user)
                                               (not= agent-user approver-user))))
    (throw (ex-info "invalid listener configuration" {})))
  (let [socket (socket-path! socket-path)
        admin-socket (some-> admin-socket-path socket-path!)
        terminal-socket (some-> terminal-socket-path socket-path!)
        db-path (database-path! (:db-path config))
        passphrase-file (when terminal-socket (.resolveSibling (path db-path) "terminal-passphrase"))
        broker (broker/open! (assoc config :db-path db-path))
        cleanup (atom [#(.close ^Closeable broker)])]
    (try
      (let [listener (bind! socket cleanup)
            _ (set-socket-mode! socket socket-group)
            _ (when socket-agent-acl? (allow-user! socket agent-user))
            http (HttpServer/create (InetSocketAddress. (InetAddress/getByName "127.0.0.1") (int client-port)) 16)
            _ (swap! cleanup conj #(.stop http 0))
            workers (Executors/newVirtualThreadPerTaskExecutor)
            _ (swap! cleanup conj #(.shutdownNow workers))
            timer (doto (java.util.concurrent.ScheduledThreadPoolExecutor. 1) (.setRemoveOnCancelPolicy true))
            _ (swap! cleanup conj #(.shutdownNow timer))]
        (.createContext http "/" (client-handler broker approval-origin))
        (.setExecutor http workers)
        (.start http)
        (let [local-listener (when local-address (local/start! broker local-address))
              _ (when local-listener (swap! cleanup conj #(.close ^Closeable local-listener)))
              admin-listener (when admin-socket (bind! admin-socket cleanup))
              terminal-listener (when terminal-socket (bind! terminal-socket cleanup))
              _ (when admin-socket (set-socket-mode! admin-socket nil))
              _ (when terminal-socket
                  (set-socket-mode! terminal-socket nil)
                  (when (and approver-user terminal-approver-acl?) (allow-user! terminal-socket approver-user)))
              services (cond-> [[listener #{agent-user} (partial api/agent broker) MAX_AGENT_CONNECTIONS]]
                         admin-listener (conj [admin-listener #{"root"} (partial admin-reply broker passphrase-file) 2])
                         terminal-listener (conj [terminal-listener (cond-> #{"root"} approver-user (conj approver-user))
                                                  (partial terminal-reply broker passphrase-file) 2]))
              acceptors (mapv (fn [[server users handler slots]]
                                (Thread/startVirtualThread #(socket-loop! server users handler workers timer slots)))
                              services)]
          (->Daemon broker (mapv first services) (remove nil? [socket admin-socket terminal-socket])
                    http (.getAddress http) workers timer acceptors (atom false) local-listener)))
      (catch Exception e
        (doseq [f (rseq @cleanup)] (try (f) (catch Exception _ nil)))
        (throw e)))))
