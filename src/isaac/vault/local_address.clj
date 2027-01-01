(ns isaac.vault.local-address
  (:require [clojure.string :as str]
            [isaac.vault.broker :as broker]
            [isaac.vault.call :as call]
            [isaac.vault.call-http :as call-http]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.local-wire :as wire]
            [isaac.vault.stream-http :as http]
            [isaac.vault.stream-redaction :as redact])
  (:import (java.io BufferedInputStream ByteArrayInputStream Closeable EOFException)
           (java.net InetAddress InetSocketAddress ServerSocket Socket SocketException)
           (java.security MessageDigest)
           (java.util HexFormat)
           (java.util.concurrent Executors RejectedExecutionException ScheduledThreadPoolExecutor Semaphore TimeUnit)))

(def MAX_STREAMS 32)
(def MAX_PEERS 64)
(def WRONG_PASS_LIMIT 60)
(def HEAD_MS 5000)
(def SILENCE_MS 300000)
(def TOTAL_MS 3600000)

(defn valid? [{:keys [port passes] :as cfg}]
  (and (map? cfg) (= #{:port :passes} (set (keys cfg))) (int? port) (<= 0 port 65535)
       (map? passes) (<= 1 (count passes) 64) (apply distinct? (map str/lower-case (filter string? (vals passes))))
       (every? (fn [[name hash]]
                 (and (string? name) (re-matches #"[A-Za-z0-9_-]{1,64}" name)
                      (string? hash) (re-matches #"(?i)[a-f0-9]{64}" hash))) passes)))

(defn- route [request]
  (when-let [[_ method target] (re-matches #"([^ ]+) ([^ ]+) HTTP/1\.[01]" request)]
    (when-let [[_ site rest] (re-matches #"/([a-z0-9][a-z0-9-]{0,63})(/.*)" target)]
      {:method method :site site :rest rest})))

(defn- pass-value [headers key-header]
  (let [bearer (get headers "authorization")
        own (when-not (= "authorization" key-header) (get headers key-header))]
    (cond
      (and (= 1 (count bearer)) (not own)) (second (re-matches #"(?i)Bearer ([!-~]{1,1024})" (first bearer)))
      (and (= 1 (count own)) (not bearer)) (when (re-matches #"[!-~]{1,1024}" (first own)) (first own)))))

(defn- match-pass [passes value]
  (let [digest (integrity/sha256 (integrity/utf8 (or value "")))]
    ;; Match every configured digest even when the first matches; names are not credentials.
    (reduce (fn [match [name expected]]
              (if (and (MessageDigest/isEqual digest expected) value) name match)) nil passes)))

(defn- too-many-failures? [failures]
  (let [window (quot (System/nanoTime) (* 60 1000 1000 1000))]
    (>= (second (swap! failures (fn [[previous n]] [window (if (= previous window) (min (inc n) 61) 1)])))
        (inc WRONG_PASS_LIMIT))))

(defn- verify-head! [port headers]
  (when (or (contains? headers "origin")
            (not (#{[(str "127.0.0.1:" port)] [(str "localhost:" port)]} (get headers "host"))))
    (wire/reject! 403 "call not allowed")))

(defn- forwarded [policy headers pass]
  (let [connection-fields (wire/connection-fields headers)]
    (into {} (keep (fn [name]
                     (let [field (str/lower-case name)
                           values (get headers field)]
                       (when (and (not (connection-fields field)) (seq values)
                                  (not-any? #(str/includes? % pass) values))
                         [name values]))))
          (concat ["Content-Type" "Accept"] (:forward-headers policy)))))

(defn- close! [^Closeable value]
  (try (.close value) (catch Exception _ nil)))

(defn- cancel-with! [state f]
  (let [[old _] (swap-vals! state #(if (= :open (:status %)) (assoc % :cancel f) %))]
    (when (not= :open (:status old)) (f))))

(defn- stop! [state ^Socket socket]
  (let [[old _] (swap-vals! state #(if (= :open (:status %)) (assoc % :status :stopped) %))]
    (when (= :open (:status old))
      (close! socket)
      (when-let [cancel (:cancel old)] (cancel)))))

(defn- assert-open! [state]
  (when-not (= :open (:status @state)) (throw (EOFException.))))

(defn- scavenge! [pools]
  (locking pools
    (doseq [[site {:keys [live? client]}] @pools :when (not (live?))]
      (swap! pools dissoc site)
      (http/close-pool! client))))

(defn- new-pool [ssl silence-ms key]
  {:blank (call-http/redactor key) :nodes (redact/scanner (call-http/key-forms key))
   :client (http/open-pool ssl silence-ms MAX_STREAMS)})

(defn- with-pool! [{:keys [pools ssl silence-ms]} site {:keys [generation key-live? key]} send!]
  (if generation
    (let [pool (locking pools
                 (when-not (and @pools (key-live?)) (wire/reject! 502 "call may have gone through"))
                 (let [old (get @pools site)]
                   (if (identical? (:generation old) generation) old
                       (let [pool (assoc (new-pool ssl silence-ms key) :generation generation :live? key-live?)]
                         (when old (http/close-pool! (:client old)))
                         (swap! pools assoc site pool)
                         pool))))]
      (send! pool))
    (let [{:keys [client] :as pool} (new-pool ssl silence-ms key)]
      (try (send! pool) (finally (http/close-pool! client))))))

(defn- broker-error! [response {:keys [id error status]}]
  (cond
    (= "pending" status) (response 403 "approval needed" id)
    (#{"call rate limited" "rate limited" "too many pending"} error) (response 429 "rate limited" nil)
    (= "call not allowed" error) (response 403 error nil)
    :else (response 502 "call may have gone through" nil)))

(defn- monitor! [{:keys [^ScheduledThreadPoolExecutor timer silence-ms total-ms broker]} socket state touch-at expires-at]
  (let [deadline (+ (System/nanoTime) (* total-ms 1000000))
        check! (fn []
                 (let [now (System/nanoTime)]
                   (when (or (>= now deadline) (>= (- now @touch-at) (* silence-ms 1000000))
                             (>= (.toEpochMilli ^java.time.Instant ((:clock broker))) @expires-at))
                     (stop! state socket))))]
    (.scheduleAtFixedRate timer ^Runnable check! 0 (min 100 silence-ms total-ms) TimeUnit/MILLISECONDS)))

(defn- audit-blank [blank pass]
  (let [pass-blank (when pass (call-http/redactor pass))]
    (fn [text] (when text (cond->> text blank (call-http/scrub blank) pass-blank (call-http/scrub pass-blank))))))

(defn- relay! [{:keys [broker workers] :as server} socket in out state touch! expired-at route headers pass staged audit]
  (let [{:keys [site method rest]} route
        target (call/prepare-target method rest)
        stop #(stop! state socket)
        reply! (fn [code error id]
                 (assert-open! state)
                 (vswap! audit assoc :code code :started? true)
                 (vswap! audit assoc :bytes (wire/write-error! out code error id)))
        {:keys [reply intent grant key discard-key! key-live? generation] :as prepared}
        (broker/prepare-stream! broker site target)]
    (if reply (broker-error! reply! reply)
        (let [settings (:policy intent)
              ^bytes data staged
              outbound (assoc target :headers (forwarded settings headers pass)
                                     :length (if data (alength data) 0)
                                     :body (when data (ByteArrayInputStream. data)))
              sent? (volatile! false)
              chunked? (volatile! false)]
          (.submit ^java.util.concurrent.ExecutorService workers ^Runnable
                   #(try (.read ^java.io.InputStream in) (finally (stop))))
          (try
            (with-pool! server site prepared
              (fn [{:keys [client blank] :as pool}]
                (vswap! audit assoc :blank blank)
                (http/send! client settings outbound key pool
                            {:authorize! #(and (= :open (:status @state)) (or (not generation) (key-live?))
                                               (broker/claim-stream! broker intent grant stop expired-at))
                             :sent? sent? :install-cancel! #(cancel-with! state %)
                             :start! (fn [code fields entity?]
                                       (assert-open! state)
                                       (vreset! chunked? (and entity? (not= "HEAD" method)))
                                       (vswap! audit assoc :started? true :code code)
                                       (wire/head! out code fields
                                                   (cond @chunked? "Transfer-Encoding: chunked\r\n"
                                                         (#{204 304} code) ""
                                                         :else "Content-Length: 0\r\n")))
                             :write! (fn [segment n]
                                       (assert-open! state)
                                       (wire/chunk! out segment n)
                                       (vswap! audit update :bytes + n)
                                       (touch!))
                             :finish! #(do (assert-open! state) (when @chunked? (wire/end! out)))
                             :touch! touch! :reject-key! discard-key!})))
            (catch Exception e
              (when (and (= :open (:status @state)) (not (:started? @audit)))
                (if (:refused (ex-data e)) (reply! 403 "call not allowed" nil)
                    (reply! 502 "call may have gone through" nil))))
            (finally (broker/finish-stream! broker stop)))))))

(defn- handle! [{:keys [broker port passes failures ^Semaphore slots maximum] :as server} ^Socket socket state]
  (let [in (BufferedInputStream. (.getInputStream socket))
        out (.getOutputStream socket)
        audit (volatile! {:bytes 0 :code 502})
        last-activity (volatile! (System/nanoTime))
        expires (volatile! Long/MAX_VALUE)
        touch! #(vreset! last-activity (System/nanoTime))
        alarm (monitor! server socket state last-activity expires)]
    (try
      (.setSoTimeout socket HEAD_MS)
      (let [{:keys [request headers]} (wire/read-head! in)
            {:keys [site method rest] :as route} (route request)
            policy (get (:policy broker) ["call" site])
            pass (pass-value headers (some-> (:header policy) str/lower-case))
            name (match-pass passes pass)]
        (when-not name
          (if (too-many-failures? failures) (wire/reject! 429 "rate limited") (wire/reject! 401 "wrong pass")))
        (vswap! audit assoc :pass name :pass-value pass)
        (verify-head! port headers)
        (when (some (wire/connection-fields headers) ["host" "authorization" (some-> (:header policy) str/lower-case)])
          (wire/reject! 403 "call not allowed"))
        (let [length (wire/body-length headers maximum)
              target (call/prepare-target method rest)]
          (when-not (and (:allowed-calls policy) (not (:error target)) (call/allowed? policy target))
            (wire/reject! 403 "call not allowed"))
          (vswap! audit assoc :site site :method method :path (:path target))
          (when-not (.tryAcquire slots) (wire/reject! 503 "calls busy"))
          (try
            (.setSoTimeout socket 0)
            (touch!)
            (let [body (wire/read-body! in length maximum touch!)]
              (relay! server socket in out state touch! expires route headers pass body audit))
            (finally (.release slots)))))
      (catch clojure.lang.ExceptionInfo e
        (when-let [{:keys [code error]} (ex-data e)]
          (when (and code (= :open (:status @state)) (not (:started? @audit)))
            (vswap! audit assoc :code code :bytes (wire/write-error! out code error nil)))))
      (catch java.io.IOException _ nil)
      (finally
        (swap! state assoc :status :done)
        (close! socket)
        (.cancel alarm false)
        (let [{:keys [blank pass-value] :as event} @audit]
          (broker/audit-stream! broker event (audit-blank blank pass-value)))))))

(defn- serve! [{:keys [^ServerSocket listener ^Semaphore peers workers active] :as server}]
  (try
    (while (not (.isClosed listener))
      (let [socket (.accept listener)]
        (if-not (.tryAcquire peers)
          (try (wire/write-error! (.getOutputStream socket) 503 "calls busy" nil) (finally (close! socket)))
          (let [state (atom {:status :open})]
            (swap! active assoc socket state)
            (try
              (.submit ^java.util.concurrent.ExecutorService workers ^Runnable
                       #(try (handle! server socket state)
                             (finally (close! socket) (swap! active dissoc socket) (.release peers))))
              (catch RejectedExecutionException _ (close! socket) (swap! active dissoc socket) (.release peers)))))))
    (catch SocketException _ nil)))

(defrecord LocalListener [^ServerSocket listener port acceptor workers timer active pools]
  Closeable
  (close [_]
    (close! listener)
    (.join ^Thread acceptor 1000)
    (doseq [[socket state] @active] (stop! state socket))
    (locking pools
      (doseq [{:keys [client]} (vals (first (reset-vals! pools nil)))] (http/close-pool! client)))
    (.shutdownNow ^ScheduledThreadPoolExecutor timer)
    (.shutdownNow ^java.util.concurrent.ExecutorService workers)
    (.awaitTermination ^java.util.concurrent.ExecutorService workers 5 TimeUnit/SECONDS)))

(defn start! [broker {:keys [port passes] :as cfg}]
  (when-not (valid? cfg) (throw (ex-info "invalid local address configuration" {})))
  (let [listener (ServerSocket.)]
    (try
      (.bind listener (InetSocketAddress. (InetAddress/getByName "127.0.0.1") (int port)) 64)
      (let [{:keys [ssl local-silence-ms local-total-ms local-max-bytes]} (:call-transport broker)
            opts {:port (.getLocalPort listener) :broker broker :listener listener :ssl ssl
                  :active (atom {}) :pools (atom {}) :failures (atom [nil 0])
                  :slots (Semaphore. MAX_STREAMS) :peers (Semaphore. MAX_PEERS)
                  :silence-ms (or local-silence-ms SILENCE_MS) :total-ms (or local-total-ms TOTAL_MS)
                  :maximum (or local-max-bytes wire/MAX_BODY)
                  :passes (mapv (fn [[name hash]] [name (.parseHex (HexFormat/of) ^String hash)]) passes)
                  :workers (Executors/newVirtualThreadPerTaskExecutor)
                  :timer (doto (ScheduledThreadPoolExecutor. 2) (.setRemoveOnCancelPolicy true))}]
        (.scheduleWithFixedDelay ^ScheduledThreadPoolExecutor (:timer opts) ^Runnable #(scavenge! (:pools opts))
                                 100 100 TimeUnit/MILLISECONDS)
        (map->LocalListener (assoc opts :acceptor (Thread/startVirtualThread #(serve! opts)))))
      (catch Exception e (close! listener) (throw e)))))
