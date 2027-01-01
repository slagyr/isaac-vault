(ns streaming.benchmark
  (:require [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.https-fixture :as https]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.local-address :as local])
  (:import (java.io Closeable InputStream)
           (java.lang.management ManagementFactory)
           (java.net Socket URI)
           (java.net.http HttpClient HttpClient$Version HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.time Duration)
           (java.util HexFormat)
           (java.util.concurrent Callable CountDownLatch Executors TimeUnit)))

(def CONCURRENCY 32)
(def PIECES 20)
(def PIECE (byte-array (repeat 1024 (byte 120))))
(def PASS "fixture-only")
(def APPROVAL_ORIGIN "https://approve.example")
(def PASSES {"bench" (.formatHex (HexFormat/of) (integrity/sha256 (integrity/utf8 PASS)))})

(defn- exchange! [jobs exchange]
  (let [job (get @jobs (.getRawQuery (.getRequestURI exchange)))]
    (.sendResponseHeaders exchange 200 0)
    (with-open [out (.getResponseBody exchange)]
      (if (:slow? job)
        (let [bytes (byte-array 16384)]
          (dotimes [_ 65536]
            (.write out bytes)
            (.flush out)
            (swap! (:produced job) + (alength bytes))))
        (let [{:keys [ready sent ack ports]} job]
          (swap! ports conj (.getPort (.getRemoteAddress exchange)))
          (.countDown ^CountDownLatch ready)
          (when-not (.await ^CountDownLatch ready 15 TimeUnit/SECONDS) (throw (ex-info "not all streams opened" {})))
          (doseq [[timestamp consumed] (map vector sent ack)]
            (deliver timestamp (System/nanoTime))
            (.write out PIECE)
            (.flush out)
            (when-not (deref consumed 15000 nil) (throw (ex-info "reader timeout" {})))))))))

(defn- measure! [client base local? path {:keys [sent ack]}]
  (let [request (cond-> (HttpRequest/newBuilder (URI. (str base path)))
                  local? (.header "Authorization" (str "Bearer " PASS)))
        request (-> request (.timeout (Duration/ofSeconds 20)) (.POST (HttpRequest$BodyPublishers/noBody)) .build)
        submitted (System/nanoTime)
        reply (.send ^HttpClient client request (HttpResponse$BodyHandlers/ofInputStream))]
    (when-not (= 200 (.statusCode reply)) (throw (ex-info "unexpected status" {:status (.statusCode reply)})))
    (with-open [^InputStream in (.body reply)]
      (let [samples (mapv (fn [timestamp consumed]
                            (when-not (= (alength PIECE) (alength (.readNBytes in (alength PIECE))))
                              (throw (ex-info "truncated fixture" {})))
                            (let [n (- (System/nanoTime) @timestamp)] (deliver consumed true) (/ n 1e6)))
                          sent ack)]
        (when-not (= -1 (.read in)) (throw (ex-info "extra data" {})))
        {:relay-ms samples :first-from-submit-ms (+ (first samples) (/ (- @(first sent) submitted) 1e6))}))))

(defn- round! [jobs workers client base local? label]
  (let [ready (CountDownLatch. CONCURRENCY)
        ports (atom #{})
        entries (into {} (map (fn [i] [(str label "-" i) {:ready ready :ports ports
                                                        :sent (vec (repeatedly PIECES promise))
                                                        :ack (vec (repeatedly PIECES promise))}]))
                      (range CONCURRENCY))]
    (swap! jobs merge entries)
    (try
      (let [tasks (mapv (fn [[label job]]
                          (.submit ^java.util.concurrent.ExecutorService workers ^Callable
                                   #(measure! client base local? (str "/fruit?" label) job))) entries)]
        {:samples (mapv #(.get ^java.util.concurrent.Future % 25 TimeUnit/SECONDS) tasks) :ports @ports})
      (finally (swap! jobs #(apply dissoc % (keys entries)))))))

(defn- percentiles [samples]
  (let [ordered (vec (sort samples))]
    (mapv (fn [q] (nth ordered (dec (int (Math/ceil (* q (count ordered))))))) [0.5 0.95 0.99])))

(defn- summarize [{:keys [samples]}]
  {:first-relay-ms (percentiles (map (comp first :relay-ms) samples))
   :later-relay-ms (percentiles (mapcat (comp rest :relay-ms) samples))
   :first-from-submit-ms (percentiles (map :first-from-submit-ms samples))})

(defn- heap []
  (System/gc)
  (.getUsed (.getHeapMemoryUsage (ManagementFactory/getMemoryMXBean))))

(defn- slow! [jobs local]
  (let [produced (atom 0)]
    (swap! jobs assoc "slow" {:slow? true :produced produced})
    (with-open [socket (Socket.)]
      (.setReceiveBufferSize socket 4096)
      (.connect socket (java.net.InetSocketAddress. "127.0.0.1" (int (:port local))))
      (let [before (heap)]
        (.write (.getOutputStream socket)
                (integrity/utf8 (str "POST /fruit/fruit?slow HTTP/1.1\r\nHost: localhost:" (:port local)
                                     "\r\nAuthorization: Bearer " PASS "\r\n\r\n")))
        ;; This deliberately holds the receiver idle, rather than using a timing gate as a test.
        (Thread/sleep 2000)
        (let [first @produced after-first (heap)]
          (Thread/sleep 5000)
          (println {:slow-reader {:offered-mib 1024 :upstream-written-at-2s first :upstream-written-at-7s @produced
                                  :heap-before before :heap-at-2s after-first :heap-at-7s (heap)}}))))))

(defn -main [& _]
  (let [jobs (atom {})
        practice (https/start! #(exchange! jobs %))
        credential (auth/create "benchmark")
        options {:db-path ":memory:" :approval-origin APPROVAL_ORIGIN :credentials [(:registration credential)]
                 :mac-key (byte-array 32) :vault (fn [_ _] {:key "orchard-credential"})
                 :call-transport {:ssl (https/trust)}
                 :policy {["call" "fruit"] {:ref "fruit" :pin (:origin practice) :tier :standing
                                           :header "X-Api-Key" :calls-per-minute 10000
                                           :allowed-calls [["POST" "/fruit"]]}}}]
    (with-open [_ ^Closeable (:service practice)
                service (broker/open! options)
                listener (local/start! service {:port 0 :passes PASSES})
                workers (Executors/newVirtualThreadPerTaskExecutor)
                direct (-> (HttpClient/newBuilder) (.version HttpClient$Version/HTTP_1_1)
                           (.sslContext (https/trust)) .build)
                downstream (-> (HttpClient/newBuilder) (.version HttpClient$Version/HTTP_1_1) .build)]
      (let [id (:id (broker/request! service "call" {:site "fruit"}))
            challenge (get-in (json/read-json (broker/challenge-options service id)) ["publicKey" "challenge"])
            proof (auth/assertion credential challenge APPROVAL_ORIGIN)
            base (str "http://127.0.0.1:" (:port listener) "/fruit")]
        ;; A real signed standing grant keeps authorization in the measured path.
        (when-not (= "approved" (broker/approve! service id proof)) (throw (ex-info "fixture approval failed" {})))
        (let [warm-direct (round! jobs workers direct (:origin practice) false "direct-warm")
              warm-local (round! jobs workers downstream base true "local-warm")
              plain (round! jobs workers direct (:origin practice) false "direct")
              vaulted (round! jobs workers downstream base true "local")]
          (println {:concurrency CONCURRENCY :pieces-per-answer PIECES :piece-bytes (alength PIECE)
                    :percentiles [50 95 99] :direct (summarize plain) :vault (summarize vaulted)
                    :reused-direct (count (filter (:ports warm-direct) (:ports plain)))
                    :reused-vault (count (filter (:ports warm-local) (:ports vaulted)))})
          (slow! jobs listener))))))
