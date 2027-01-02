(ns isaac.vault.local-address-spec
  (:require [clojure.string :as str]
            [isaac.vault.api :as api]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.https-fixture :as https]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.local-address :as sut]
            [isaac.vault.local-wire :as wire]
            [isaac.vault.page :as page]
            [isaac.vault.store :as store]
            [isaac.vault.stream-http :as http]
            [speclj.core :refer :all])
  (:import (java.io BufferedInputStream Closeable EOFException IOException InputStream)
           (java.net Socket URI)
           (java.net.http HttpClient HttpClient$Version HttpRequest HttpRequest$BodyPublishers
                          HttpResponse HttpResponse$BodyHandlers)
           (java.nio.charset StandardCharsets)
           (java.time Duration Instant)
           (java.util HexFormat)
           (java.util.concurrent CountDownLatch Semaphore TimeUnit)))

(def PASS "fixture-pass")
(def KEY "orchard-secret")
(def ORIGIN "https://approve.example")
(def PASSES {"runner" (.formatHex (HexFormat/of) (integrity/sha256 (integrity/utf8 PASS)))})

(defn connect [listener]
  (doto (Socket. "127.0.0.1" (:port listener)) (.setSoTimeout 3000)))

(defn send! [^Socket socket text]
  (let [out (.getOutputStream socket)]
    (.write out (integrity/utf8 text))
    (.flush out)))

(defn request! [listener target headers & [body]]
  (with-open [socket (connect listener)]
    (send! socket (str "POST " target " HTTP/1.1\r\nHost: localhost:" (:port listener) "\r\n" headers "\r\n" body))
    (String. (.readAllBytes (.getInputStream socket)) StandardCharsets/UTF_8)))

(defn- upload-head! [^Socket peer listener path headers]
  (send! peer (str "POST /fruit/fruit" path " HTTP/1.1\r\nHost: localhost:" (:port listener) "\r\n"
                   "Authorization: Bearer " PASS "\r\n" headers "\r\n")))

(defn- response-head! [in]
  (let [head (wire/read-head! in)] (:request head)))

(defn- piece! [in]
  (let [size (Integer/parseInt (wire/line! in 16) 16)
        bytes (.readNBytes ^java.io.InputStream in size)]
    (wire/line! in 0)
    (String. bytes StandardCharsets/UTF_8)))

(defn- await! [f]
  (let [end (+ (System/nanoTime) 2000000000)]
    (loop []
      (or (f) (when (< (System/nanoTime) end) (Thread/sleep 1) (recur))))))

(defn- authorized-headers [] (str "Authorization: Bearer " PASS "\r\n"))

(defn- hold-response! [exchange reached release]
  (.sendResponseHeaders exchange 200 0)
  (let [out (.getResponseBody exchange)]
    (.write out (integrity/utf8 "begin!"))
    (.flush out)
    (deliver reached true)
    (deref release 5000 nil)))

(defn- java-call! [^HttpClient client listener target publisher]
  (let [request (-> (HttpRequest/newBuilder (URI. (str "http://127.0.0.1:" (:port listener) "/fruit/fruit" target)))
                    (.timeout (Duration/ofSeconds 5))
                    (.header "Authorization" (str "Bearer " PASS))
                    (.POST publisher)
                    .build)]
    (.sendAsync client request (HttpResponse$BodyHandlers/ofInputStream))))

(defn approve!
  ([service credential] (approve! service credential (:id (broker/request! service "call" {:site "fruit"}))))
  ([service credential id]
   (let [challenge (get-in (json/read-json (broker/challenge-options service id)) ["publicKey" "challenge"])]
     (should= "approved" (broker/approve! service id (auth/assertion credential challenge ORIGIN)))
     id)))

(describe "The vault local address"
  (with recorded (atom []))
  (with clock (atom (Instant/parse "2027-01-01T12:00:00Z")))
  (with witnessed (atom []))
  (with reads (atom 0))
  (with response (atom [200 {"Content-Type" "text/plain" "Retry-After" "9" "Set-Cookie" "private=1"} "hello"]))
  (with practice (let [recorded @recorded response @response]
                   (https/start! (fn [exchange]
                                (swap! recorded conj {:headers (into {} (.getRequestHeaders exchange))
                                                      :target (str (.getRequestURI exchange))
                                                      :body (slurp (.getRequestBody exchange))
                                                      :port (.getPort (.getRemoteAddress exchange))})
                                (if (fn? @response) (@response exchange) (apply https/send! exchange @response))))))
  (with credential (auth/create "fixture-approver"))
  (with options (let [clock @clock witnessed @witnessed reads @reads]
                  {:approval-origin ORIGIN :db-path ":memory:" :mac-key (byte-array 32)
                   :clock #(deref clock) :witness! #(swap! witnessed conj %)
                   :credentials [(:registration @credential)]
                   :vault (fn [_ _] (swap! reads inc) {:key KEY})
                   :call-transport {:ssl (https/trust)}
                   :policy {["call" "fruit"] {:tier :standing :ref "fruit" :pin (:origin @practice)
                                             :header "X-Api-Key" :allowed-calls [["POST" "/fruit"]]
                                             :forward-headers ["X-Flavor"]}}}))
  (with service (broker/open! @options))
  (with listener (sut/start! @service {:port 0 :passes PASSES}))
  (after (.close ^Closeable @listener) (.close ^Closeable @service) (.close ^Closeable (:service @practice)))

  (it "rejects a bad pass before policy, origin or approval"
    (should-contain "401" (request! @listener "/unknown/fruit" "Origin: https://page.example\r\n"))
    (should= [] (broker/pending @service))
    (should= [] @@recorded))

  (it "uses the existing approval and strips the pass and cookies"
    (should-contain "{\"error\":\"approval needed\",\"id\":\"req-1\"}"
                    (request! @listener "/fruit/fruit" (authorized-headers)))
    (should= [] @@recorded)
    (approve! @service @credential "req-1")
    (let [reply (request! @listener "/fruit/fruit?pick=yes"
                          (str "X-Api-Key: " PASS "\r\nCookie: private=2\r\nX-Flavor: tart\r\n"
                               "Content-Type: text/plain\r\nAccept: text/plain\r\nContent-Length: 4\r\n") "body")
          {:keys [headers target body]} (first @@recorded)]
      (should-contain "200" reply)
      (should-contain "0\r\n\r\n" reply)
      (should-contain "Retry-After: 9" reply)
      (should-not-contain "private=1" reply)
      (should= [KEY] (get headers "X-api-key"))
      (should= ["tart"] (get headers "X-flavor"))
      (should= ["identity"] (get headers "Accept-encoding"))
      (should-not-contain PASS (pr-str headers))
      (should-not-contain "private=2" (pr-str headers))
      (should= "/fruit?pick=yes" target)
      (should= "body" body)))

  (it "answers a default Java client in HTTP/1.1 before and after approval"
    (let [reached (promise) release (promise)]
      (reset! @response #(hold-response! % reached release))
      (with-open [client (HttpClient/newHttpClient)]
        (try
          (let [send! #(-> (java-call! client @listener "" (HttpRequest$BodyPublishers/noBody)) (.get 5 TimeUnit/SECONDS))
                ^HttpResponse refused (send!)]
            (with-open [in (.body refused)]
              (should= 403 (.statusCode refused))
              (should= HttpClient$Version/HTTP_1_1 (.version refused))
              (should= {"error" "approval needed" "id" "req-1"} (json/read-json (slurp in))))
            (should= [] @@recorded)
            (approve! @service @credential "req-1")
            (let [^HttpResponse allowed (send!)]
              (with-open [^InputStream in (.body allowed)]
                (should= 200 (.statusCode allowed))
                (should= HttpClient$Version/HTTP_1_1 (.version allowed))
                (should= "begin!" (String. (.readNBytes in 6) StandardCharsets/UTF_8))
                (deliver release true)
                (should= -1 (.read in)))))
          (finally (deliver release true) (.shutdownNow client))))))

  (it "streams three concurrent Java calls with uploads larger than 2 MiB"
    (approve! @service @credential)
    (let [upload (.repeat "plum" (* 768 1024))
          release (promise)]
      (reset! @response (fn [exchange]
                          (.sendResponseHeaders exchange 200 0)
                          (let [out (.getResponseBody exchange)]
                            (.write out (integrity/utf8 "begin!"))
                            (.flush out)
                            (when (deref release 5000 nil)
                              (.write out (integrity/utf8 " done"))))))
      (with-open [client (HttpClient/newHttpClient)]
        (try
          (let [calls (mapv #(java-call! client @listener (str "?call=" %) (HttpRequest$BodyPublishers/ofString upload))
                            (range 3))
                responses (mapv #(.get % 5 TimeUnit/SECONDS) calls)
                streams (mapv #(.body ^HttpResponse %) responses)]
            (try
              (should= [200 200 200] (mapv #(.statusCode ^HttpResponse %) responses))
              (should= (repeat 3 HttpClient$Version/HTTP_1_1) (map #(.version ^HttpResponse %) responses))
              (doseq [^InputStream in streams]
                (should= "begin!" (String. (.readNBytes in 6) StandardCharsets/UTF_8)))
              (deliver release true)
              (should= [" done" " done" " done"] (mapv slurp streams))
              (finally (doseq [^InputStream in streams] (.close in))))
            (should= #{"/fruit?call=0" "/fruit?call=1" "/fruit?call=2"} (set (map :target @@recorded)))
            (should= [true true true] (mapv #(= upload (:body %)) @@recorded)))
          (finally (deliver release true) (.shutdownNow client))))))

  (it "ignores a single mixed-case h2c offer and does not forward its negotiation headers"
    (let [settings (update-in @options [:policy ["call" "fruit"] :forward-headers] conj "HTTP2-Settings")]
      (with-open [service (broker/open! settings) local (sut/start! service {:port 0 :passes PASSES})]
        (approve! service @credential)
        (doseq [connection ["Connection: Upgrade\r\n" ""]]
          (let [reply (request! local "/fruit/fruit"
                                (str (authorized-headers) connection "Upgrade: H2c\r\n"
                                     "HTTP2-Settings: offered\r\nX-Flavor: tart\r\n"))
                {:keys [headers]} (last @@recorded)]
            (should-contain "HTTP/1.1 200 " reply)
            (should= ["tart"] (get headers "X-flavor"))
            ;; The upstream HTTP client can generate its own keep-alive header, not the caller's Upgrade.
            (let [fields (mapv str/lower-case (get headers "Connection"))]
              (should (contains? #{[] ["keep-alive"]} fields)))
            (should-not (contains? headers "Upgrade"))
            (should-not (contains? headers "Http2-settings")))))))

  (it "shows the configured pass name, not the crew name sent by the local caller"
    (let [reply (request! @listener "/fruit/fruit" (str (authorized-headers) "Crew: pretender\r\n"))
          id (get (json/read-json (last (str/split reply #"\r\n\r\n" 2))) "id")
          html (last (page/response @service ORIGIN "GET" (str "/approval/" id) ["approve.example"] []))]
      (should-contain "HTTP/1.1 403 " reply)
      (should-contain "<dt>Asked by</dt><dd>runner</dd>" html)
      (should-not-contain "pretender" html)
      (should-not-contain PASS html)))

  (it "keeps a crew's pending request separate without making the approval pass-specific"
    (let [params {:site "fruit" :crew "pickers"}
          crew (broker/request! @service "call" params)]
      (should= {:id "req-1" :status "pending"} crew)
      (dotimes [_ 2]
        (should-contain "{\"error\":\"approval needed\",\"id\":\"req-2\"}"
                        (request! @listener "/fruit/fruit" (authorized-headers))))
      (let [html (last (page/response @service ORIGIN "GET" "/" ["approve.example"] []))]
        (should-contain "pickers asked just now" html)
        (should-contain "as reported by Isaac" html)
        (should-contain "runner asked just now" html))
      (should= crew (broker/request! @service "call" params))
      (approve! @service @credential "req-2")
      (should= 200 (:code (broker/call! @service "fruit" {:method "POST" :path "/fruit"})))))

  (it "rejects a nominated credential header and does not forward other nominated hop-by-hop fields"
    (approve! @service @credential)
    (should-contain "403" (request! @listener "/fruit/fruit"
                                    (str (authorized-headers) "Connection: X-Api-Key\r\n")))
    (should= [] @@recorded)
    (should-contain "200" (request! @listener "/fruit/fruit"
                                    (str (authorized-headers) "Connection: close, X-Flavor\r\nX-Flavor: local\r\n")))
    (should-be-nil (get-in (first @@recorded) [:headers "X-flavor"])))

  (it "accepts plain chunked uploads and forwards only the decoded body"
    (approve! @service @credential)
    (should-contain "200" (request! @listener "/fruit/fruit"
                                    (str (authorized-headers) "Transfer-Encoding: chunked\r\n")
                                    "2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n"))
    (should= "body" (:body (first @@recorded))))

  (it "keeps a per-use approval and its in-flight answer alive after claiming it"
    (let [options (assoc-in @options [:policy ["call" "fruit"] :tier] :per-use)
          reached (promise) release (promise)]
      (reset! @response #(hold-response! % reached release))
      (with-open [service (broker/open! options)
                  local (sut/start! service {:port 0 :passes PASSES})
                  peer (connect local)]
        (approve! service @credential)
        (send! peer (str "POST /fruit/fruit HTTP/1.1\r\nHost: localhost:" (:port local) "\r\n"
                         (authorized-headers) "\r\n"))
        (should= true (deref reached 3000 nil))
        (should-contain "approval needed" (request! local "/fruit/fruit" (authorized-headers)))
        (let [in (BufferedInputStream. (.getInputStream peer))]
          (should-contain "200" (response-head! in))
          (should= "begin!" (piece! in))
          (deliver release true)
          (should= "" (piece! in))))))

  (it "shares rate limits with the agent socket call path"
    (let [options (assoc-in @options [:policy ["call" "fruit"] :calls-per-minute] 1)]
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})]
        (approve! service @credential)
        (should-contain "200" (request! local "/fruit/fruit" (authorized-headers)))
        (should= {:error "call rate limited"} (broker/call! service "fruit" {:method "POST" :path "/fruit"}))
        (should= 1 (count @@recorded)))))

  (it "does not accept a pass field on the agent socket protocol"
    (should= api/INVALID (api/agent @service (json/write-json {:op "call" :site "fruit" :method "POST"
                                                               :path "/fruit" :pass PASS})))
    (should= [] (broker/pending @service)))

  (it "refuses nonlocal Host and all Origin headers before asking for approval"
    (let [good (authorized-headers)]
      (should-contain "403" (request! @listener "/fruit/fruit" (str good "Origin: null\r\n")))
      (with-open [peer (connect @listener)]
        (send! peer (str "POST /fruit/fruit HTTP/1.1\r\nHost: page.example\r\n" good "\r\n"))
        (should-contain "403" (String. (.readAllBytes (.getInputStream peer)) StandardCharsets/UTF_8))))
    (should= [] (broker/pending @service)))

  (it "throttles repeated wrong passes without asking for approval"
    (dotimes [_ sut/WRONG_PASS_LIMIT]
      (should-contain "401" (request! @listener "/fruit/fruit" "")))
    (should-contain "429" (request! @listener "/fruit/fruit" ""))
    (should-contain "approval needed" (request! @listener "/fruit/fruit" (authorized-headers))))

  (it "does not call a site without a path list"
    (with-open [service (broker/open! (update-in @options [:policy ["call" "fruit"]] dissoc :allowed-calls))
                local (sut/start! service {:port 0 :passes PASSES})]
      (should-contain "403" (request! local "/fruit/fruit" (authorized-headers)))
      (should= [] (broker/pending service))))

  (it "refuses ambiguous targets, framing and requests over the limit before reading or forwarding a body"
    (doseq [target ["/fruit//fruit" "/fruit/fruit?line=%0A" "/fruit/%2e%2e/fruit"]]
      (should-contain "403" (request! @listener target (authorized-headers))))
    (doseq [headers ["Upgrade: websocket\r\n" "Connection: upgrade\r\n"
                     "Upgrade: h2c, websocket\r\n" "Upgrade: h2c\r\nuPgRaDe: h2c\r\n"
                     "Transfer-Encoding: gzip, chunked\r\n" "Content-Encoding: gzip\r\n"]]
      (should-contain "HTTP/1.1 400 " (request! @listener "/fruit/fruit" (str (authorized-headers) headers))))
    (doseq [offer ["" "Connection: Upgrade\r\nUpgrade: h2c\r\n"]
            framing ["Expect: 100-continue\r\n" "Content-Length: 0\r\nContent-Length: 0\r\n"
                     "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n"]]
      (should-contain "HTTP/1.1 400 " (request! @listener "/fruit/fruit" (str (authorized-headers) offer framing))))
    (should-contain "413" (request! @listener "/fruit/fruit" (str (authorized-headers) "Content-Length: 33554433\r\n")))
    (should-contain "413" (request! @listener "/fruit/fruit" (str (authorized-headers) "Transfer-Encoding: chunked\r\n")
                                    "2000001\r\n"))
    (should= [] (broker/pending @service))
    (should= [] @@recorded))

  (it "ignores redirects, rejects encoded answers, and never resends an uncertain call"
    (approve! @service @credential)
    (reset! @response [302 {"Location" (str (:origin @practice) "/other")} "moved"])
    (let [reply (request! @listener "/fruit/fruit" (authorized-headers))]
      (should-contain "302" reply)
      (should-not-contain "Location" reply))
    (reset! @response [200 {"Content-Encoding" "gzip"} "no"])
    (should-contain "502" (request! @listener "/fruit/fruit" (authorized-headers)))
    (reset! @response (fn [_] nil))
    (should-contain "call may have gone through" (request! @listener "/fruit/fruit" (authorized-headers)))
    (reset! @response [503 {"Retry-After" "0"} "service busy"])
    (should-contain "service busy" (request! @listener "/fruit/fruit" (authorized-headers)))
    (should= (repeat 4 "/fruit") (map :target @@recorded)))

  (it "reuses a warm connection, drops it on a key rejection, and does not retry the 401"
    (approve! @service @credential)
    (dotimes [_ 2] (should-contain "200" (request! @listener "/fruit/fruit" (authorized-headers))))
    (should= 1 (count (distinct (map :port @@recorded))))
    (should= 1 @@reads)
    (reset! @response [401 {} "denied"])
    (should-contain "401" (request! @listener "/fruit/fruit" (authorized-headers)))
    (should= 3 (count @@recorded))
    (reset! @response [200 {} "ok"])
    (should-contain "200" (request! @listener "/fruit/fruit" (authorized-headers)))
    (should= 2 (count (distinct (map :port @@recorded))))
    (should= 2 @@reads))

  (it "lets a standing answer finish on an expired generation while new calls use a fresh key"
    (approve! @service @credential)
    (let [release (promise) reached (promise)]
      (reset! @response (fn [exchange]
                          (if (= "hold" (.getRawQuery (.getRequestURI exchange)))
                            (hold-response! exchange reached release)
                            (https/send! exchange 200 {} "ok"))))
      (try
        (with-open [peer (connect @listener)]
          (upload-head! peer @listener "?hold" "")
          (let [in (BufferedInputStream. (.getInputStream peer))]
            (should-contain "200" (response-head! in))
            (should= "begin!" (piece! in))
            (swap! @clock #(.plusSeconds % 3601))
            (should-contain "200" (request! @listener "/fruit/fruit" (authorized-headers)))
            (should= 2 @@reads)
            (deliver release true)
            (should= "" (piece! in))))
        (finally (deliver release true)))))

  (it "lets an already-authorized answer finish when another call gets a 401"
    (approve! @service @credential)
    (let [release (promise) reached (promise)]
      (reset! @response (fn [exchange]
                          (if (= "hold" (.getRawQuery (.getRequestURI exchange)))
                            (hold-response! exchange reached release)
                            (https/send! exchange 401 {} "denied"))))
      (try
        (with-open [peer (connect @listener)]
          (upload-head! peer @listener "?hold" "")
          (let [in (BufferedInputStream. (.getInputStream peer))]
            (should-contain "200" (response-head! in))
            (should= "begin!" (piece! in))
            (should-contain "401" (request! @listener "/fruit/fruit" (authorized-headers)))
            (should (await! #(empty? @(:pools @listener))))
            (deliver release true)
            (should= "" (piece! in))))
        (finally (deliver release true)))))

  (it "still cuts a retired answer on revocation of its grant"
    (let [id (approve! @service @credential)
          release (promise) reached (promise)]
      (reset! @response #(hold-response! % reached release))
      (try
        (with-open [peer (connect @listener)]
          (upload-head! peer @listener "" "")
          (let [in (BufferedInputStream. (.getInputStream peer))]
            (should-contain "200" (response-head! in))
            (should= "begin!" (piece! in))
            (swap! @clock #(.plusSeconds % 3601))
            (should (await! #(empty? @(:pools @listener))))
            ;; A retired answer must still be registered and reachable by revoke!.
            (should= 1 (count @(:stream-uses @service)))
            (should (broker/revoke-grant! @service id))
            (should-throw EOFException (piece! in))))
        (finally (deliver release true)))))

  (it "refuses over-budget uploads before reading or sending them and releases capacity for the next caller"
    (let [options (update @options :call-transport assoc :local-upload-budget 8)]
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})]
        (let [^Semaphore budget (:upload-budget local)]
          (approve! service @credential)
          (with-open [peer (connect local)]
            (upload-head! peer local "" "Content-Length: 8\r\n")
            (should (await! #(zero? (.availablePermits budget))))
            (should-contain "503" (request! local "/fruit/fruit" (str (authorized-headers) "Content-Length: 1\r\n")))
            (should= [] @@recorded))
          (should (await! #(= 8 (.availablePermits budget))))
          (should-contain "200" (request! local "/fruit/fruit" (str (authorized-headers) "Content-Length: 1\r\n") "x"))
          (should= ["x"] (map :body @@recorded))))))

  (it "counts staged chunked data against the same budget and returns it on refusal"
    (let [options (update @options :call-transport assoc :local-upload-budget 8)]
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})]
        (approve! service @credential)
        (let [chunked (str (authorized-headers) "Transfer-Encoding: chunked\r\n")]
          (should-contain "503" (request! local "/fruit/fruit" chunked "8\r\n12345678\r\n1\r\n"))
          (should= [] @@recorded)
          (should-contain "200" (request! local "/fruit/fruit" chunked "4\r\n1234\r\n4\r\n5678\r\n0\r\n\r\n"))
          (should= ["12345678"] (map :body @@recorded))))))

  (it "uses one deadline for the whole request head despite continued input"
    (let [options (update @options :call-transport assoc :local-head-ms 400)]
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})
                  peer (connect local)]
        (.setSoTimeout peer 1400)
        (send! peer "POST /fruit/fruit HTTP/1.1\r\n")
        (let [writer (Thread/startVirtualThread
                       #(try (while true (send! peer "X") (Thread/sleep 30))
                             (catch IOException _ nil)))]
          (try
            (should= -1 (.read (.getInputStream peer)))
            (finally (.close peer) (.join writer 1000))))
        (should= [] @@recorded)
        (should= [] (broker/pending service)))))

  (it "reports an expired key at the send boundary as unavailable rather than a policy denial"
    (approve! @service @credential)
    (let [clock @clock send-upstream! http/send!]
      (with-redefs [http/send! (fn [& args]
                                (swap! clock #(.plusSeconds % 3601))
                                (apply send-upstream! args))]
        (should-contain "502" (request! @listener "/fruit/fruit" (authorized-headers)))))
    (should= [] @@recorded))

  (it "writes the witnessed stream audit without queries, passes, keys, bodies or headers"
    (approve! @service @credential)
    (request! @listener "/fruit/fruit?private-query" (authorized-headers))
    (let [audit (await! #(let [event (last (store/audit-events (:conn @service)))]
                            (when (= :call/streamed (:event event)) event)))]
      (should= {:event :call/streamed :time "2027-01-01T12:00:00Z" :pass "runner" :site "fruit" :method "POST"
                :path "/fruit" :code 200 :bytes 5 :outcome :used} audit)
      (should= (:seq (store/audit-head (:conn @service))) (:seq (last @@witnessed)))))
  (it "does not show approval-needed calls as uses but does show a failed sent call"
    (should-contain "403" (request! @listener "/fruit/fruit" (authorized-headers)))
    (let [conn (:conn @service)
          html #(last (page/response @service ORIGIN "GET" "/activity" ["approve.example"] []))
          stream-events #(filter (fn [row] (= :call/streamed (:event row))) (store/audit-events conn))]
      (should (await! #(seq (stream-events))))
      (should-contain "Nothing has happened in the last seven days" (html))
      (approve! @service @credential "req-1")
      (reset! @response [503 {} "try again"])
      (should-contain "503" (request! @listener "/fruit/fruit" (authorized-headers)))
      (should (await! #(= 2 (count (stream-events)))))
      (should= [:refused :failed] (mapv :outcome (stream-events)))
      (should-contain "<b>Failed</b> fruit" (html))
      (should-not-contain "503" (html))))

  (it "opens a new connection when the server retires a warm one"
    (approve! @service @credential)
    (should-contain "200" (request! @listener "/fruit/fruit" (authorized-headers)))
    (reset! @response [200 {"Connection" "close"} "ok"])
    (should-contain "200" (request! @listener "/fruit/fruit" (authorized-headers)))
    (reset! @response [200 {} "ok"])
    (should-contain "200" (request! @listener "/fruit/fruit" (authorized-headers)))
    (should= (:port (first @@recorded)) (:port (second @@recorded)))
    (should-not= (:port (second @@recorded)) (:port (last @@recorded)))
    (should= 3 (count @@recorded)))

  (it "does not send a call when its approval ends at the send boundary but the key is still cached"
    (let [clock @clock send-upstream! http/send!
          ;; Another standing approval keeps the same key cached after the selected lease expires.
          policy (get-in @options [:policy ["call" "fruit"]])
          options (assoc @options :policy {["call" "fruit"] (assoc policy :tier :lease :lease-seconds 2)
                                          ["call" "grove"] policy})]
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})]
        (let [id (:id (broker/request! service "call" {:site "grove"}))
              challenge (get-in (json/read-json (broker/challenge-options service id)) ["publicKey" "challenge"])]
          (should= "approved" (broker/approve! service id (auth/assertion @credential challenge ORIGIN))))
        (approve! service @credential)
        (with-redefs [http/send! (fn [& args]
                                  (swap! clock #(.plusSeconds % 2))
                                  (apply send-upstream! args))]
          (should-contain "403" (request! local "/fruit/fruit" (authorized-headers))))
        (should= [] @@recorded))))

  (it "cuts silent in-progress streams on lease expiry, without a successful final chunk"
    (let [release (promise) reached (promise)
          options (update-in @options [:policy ["call" "fruit"]] assoc :tier :lease :lease-seconds 2)]
      (reset! @response #(hold-response! % reached release))
      (try
        (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})
                    peer (connect local)]
          (approve! service @credential)
          (send! peer (str "POST /fruit/fruit HTTP/1.1\r\nHost: localhost:" (:port local) "\r\n"
                           (authorized-headers) "\r\n"))
          (let [in (BufferedInputStream. (.getInputStream peer))]
            (should-contain "200" (response-head! in))
            (should= "begin!" (piece! in))
            (swap! @clock #(.plusSeconds % 2))
            (should-throw EOFException (piece! in))))
        (finally (deliver release true)))))

  (it "cuts an answer at the silence and total deadlines"
    (doseq [budget [{:local-silence-ms 750} {:local-total-ms 750}]]
      (let [release (promise) reached (promise)]
        (reset! @response #(hold-response! % reached release))
        (try
          (with-open [service (broker/open! (update @options :call-transport merge budget))
                      local (sut/start! service {:port 0 :passes PASSES}) peer (connect local)]
            (approve! service @credential)
            (send! peer (str "POST /fruit/fruit HTTP/1.1\r\nHost: localhost:" (:port local) "\r\n"
                             (authorized-headers) "\r\n"))
            (let [in (BufferedInputStream. (.getInputStream peer))]
              (should-contain "200" (response-head! in))
              (should= "begin!" (piece! in))
              (should-throw EOFException (piece! in))))
          (finally (deliver release true))))))

  (it "closes an unfinished upload at the silence deadline without sending it"
    (let [options (update @options :call-transport assoc :local-silence-ms 500)]
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})
                  peer (connect local)]
        (approve! service @credential)
        (upload-head! peer local "" "Content-Length: 2\r\n")
        (send! peer "x")
        (should= -1 (.read (.getInputStream peer)))
        (should= [] @@recorded))))

  (it "cancels the upstream immediately when the program disconnects or the listener stops"
    (approve! @service @credential)
    (doseq [disconnect! [(fn [_ peer] (.close ^Socket peer)) (fn [local _] (.close ^Closeable local))]]
      (let [release (promise) severed (promise) cancelled (promise) send-upstream! http/send!]
        (reset! @response
                (fn [exchange]
                  (.sendResponseHeaders exchange 200 0)
                  (let [out (.getResponseBody exchange) buffer (byte-array 16384)]
                    (.write out (integrity/utf8 "begin!"))
                    (.flush out)
                    (when (deref release 3000 nil)
                      (try (dotimes [_ 1024] (.write out buffer) (.flush out))
                           (catch IOException _ (deliver severed true)))))))
        (with-redefs [http/send! (fn [client settings outbound key pool hooks]
                                  (send-upstream! client settings outbound key pool
                                                  (update hooks :install-cancel!
                                                          (fn [install!]
                                                            (fn [abort!]
                                                              (install! #(do (abort!) (deliver cancelled true))))))))]
          (with-open [local (sut/start! @service {:port 0 :passes PASSES}) peer (connect local)]
            (upload-head! peer local "" "")
            (let [in (BufferedInputStream. (.getInputStream peer))]
              (should-contain "200" (response-head! in))
              (should= "begin!" (piece! in))
              (try
                (disconnect! local peer)
                (should= true (deref cancelled 2000 nil))
                (finally (deliver release true)))
              (should= true (deref severed 2500 nil))))))))

  (it "admits 32 streams, refuses the 33rd, and leaves agent calls available"
    (let [reached (CountDownLatch. 32) release (promise)
          options (assoc-in @options [:policy ["call" "fruit"] :calls-per-minute] 100)]
      (reset! @response (fn [exchange]
                          (if (= "/fruit?agent" (str (.getRequestURI exchange)))
                            (https/send! exchange 200 {} "ok")
                            (do (.countDown reached) (deref release 12000 nil)
                                (https/send! exchange 200 {} "ok")))))
      (with-open [service (broker/open! options) local (sut/start! service {:port 0 :passes PASSES})]
        (approve! service @credential)
        (let [peers (vec (repeatedly 32 #(connect local)))]
          (try
            (doseq [peer peers]
              (send! peer (str "POST /fruit/fruit HTTP/1.1\r\nHost: localhost:" (:port local) "\r\n"
                               (authorized-headers) "\r\n")))
            (should (.await reached 6 TimeUnit/SECONDS))
            (should-contain "503" (request! local "/fruit/fruit" (authorized-headers)))
            (should= 200 (:code (broker/call! service "fruit" {:method "POST" :path "/fruit?agent"})))
            (finally (deliver release true) (run! #(.close ^Socket %) peers)))))))
  (it "cuts a stream on signing-key revocation with preregistered credentials"
    (let [reached (promise) release (promise)]
      (reset! @response #(hold-response! % reached release))
      (try
        (approve! @service @credential)
        (with-open [peer (connect @listener)]
          (send! peer (str "POST /fruit/fruit HTTP/1.1\r\nHost: localhost:" (:port @listener) "\r\n"
                           (authorized-headers) "\r\n"))
          (let [in (BufferedInputStream. (.getInputStream peer))]
            (should-contain "200" (response-head! in))
            (should= "begin!" (piece! in))
            (should (broker/revoke-key! @service (get-in @credential [:registration :id])))
            (should-throw EOFException (piece! in))))
        (finally (deliver release true)))))
  )
