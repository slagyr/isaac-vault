(ns isaac.vault.daemon-spec
  (:require [clojure.string :as str]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as sut]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]
            [isaac.vault.terminal :as terminal]
            [speclj.core :refer :all])
  (:import (java.net InetSocketAddress Socket SocketException URI StandardProtocolFamily UnixDomainSocketAddress)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.nio.channels Channels SocketChannel)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.time Duration Instant)
           (java.util HexFormat)))

(def ORIGIN "https://approval.example:8443")

(defn- with-daemon [options exercise]
  (let [path (Files/createTempDirectory "vault-daemon-" (make-array FileAttribute 0))
        socket (.resolve path "agent")
        config {:socket-path (str socket) :db-path (str (.resolve path "vault.db"))
                :client-port 0 :agent-user (System/getProperty "user.name")
                :approval-origin ORIGIN :credentials []
                :policy {} :mac-key (byte-array 32) :vault (constantly nil)
                :executor {:navigate! (constantly nil) :perform! (constantly nil)}}]
    (try
      (with-open [daemon (sut/start! (merge config (cond-> options
                                                  (= :sibling (:admin-socket-path options))
                                                  (assoc :admin-socket-path (str (.resolve path "admin")))
                                                  (= :sibling (:terminal-socket-path options))
                                                  (assoc :terminal-socket-path (str (.resolve path "terminal"))))))] (exercise daemon socket))
      (finally
        (with-open [entries (Files/list path)]
          (doseq [p (iterator-seq (.iterator entries))] (Files/deleteIfExists p)))
        (Files/delete path)))))

(defn- agent-call [path msg]
  (with-open [channel (SocketChannel/open StandardProtocolFamily/UNIX)]
    (.connect channel (UnixDomainSocketAddress/of path))
    (let [out (Channels/newOutputStream channel)]
      (.write out (.getBytes (str msg "\n") java.nio.charset.StandardCharsets/UTF_8))
      (json/read-json (json/read-utf8 (Channels/newInputStream channel))))))

(describe "Daemon transports"
  (it "answers request/status on the configured Unix socket, without client operations"
    (with-daemon {} (fn [_ socket]
                   (should= {"error" "unknown request"} (agent-call socket "{\"op\":\"status\",\"id\":\"req-1\"}"))
                   (doseq [op ["approve" "add-key" "remove-key" "devices"]]
                     (should= {"error" "invalid request"} (agent-call socket (json/write-json {:op op})))))))

  (it "serves the pending list over a loopback-only HTTP listener"
    (with-daemon {}
      (fn [{:keys [client-address]} _]
        (let [uri (URI. (str "http://" (.getHostString client-address) ":" (.getPort client-address) "/pending"))
              request (-> (HttpRequest/newBuilder uri) (.timeout (Duration/ofSeconds 3)) .GET .build)]
          (with-open [client (HttpClient/newHttpClient)]
            (let [response (.send client request (HttpResponse$BodyHandlers/ofString))]
              (should (.isLoopbackAddress (.getAddress client-address)))
              (should= 200 (.statusCode response))
              (should= [] (json/read-json (.body response)))))))))

  (it "never opens a local address unless configured"
    (with-daemon {} (fn [daemon _] (should-be-nil (:local-listener daemon)))))

  (it "binds the separate listener to IPv4 loopback and closes it with the daemon"
    (let [digest (.formatHex (HexFormat/of) (integrity/sha256 (integrity/utf8 "not-a-real-pass")))]
      (with-daemon {:local-address {:port 0 :passes {"runner" digest}}}
        (fn [{:keys [local-listener] :as daemon} _]
          (let [^java.net.ServerSocket bound (:listener local-listener)
                port (:port local-listener)]
            (should= "127.0.0.1" (.getHostAddress (.getInetAddress bound)))
            (should-not= port (.getPort ^InetSocketAddress (:client-address daemon)))
            (with-open [peer (Socket. "127.0.0.1" port)]
              (.setSoTimeout peer 3000)
              (let [out (.getOutputStream peer)]
                (.write out (integrity/utf8 (str "POST /devices/options HTTP/1.1\r\nHost: localhost:" port
                                                "\r\nOrigin: " ORIGIN
                                                "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")))
                (.flush out)
                (should-start-with "HTTP/1.1 401" (slurp (.getInputStream peer)))))
            (.close daemon)
            (should-throw SocketException
                          (with-open [peer (Socket.)] (.connect peer (InetSocketAddress. "127.0.0.1" (int port)) 1000))))))))

  (it "does not unlink a replacement socket path when closed twice"
    (with-daemon {}
      (fn [daemon socket]
        (.close daemon)
        (spit (str socket) "replacement")
        (.close daemon)
        (should= "replacement" (if (Files/exists socket (make-array java.nio.file.LinkOption 0))
                                  (slurp (str socket)) :missing)))))

  (it "approves a real signed challenge from the client without including a secret in agent status"
    (let [phone (auth/create "stella")
          config {:credentials [(:registration phone)]
                  :policy {["login" "orchard"] {:tier :per-use :ref "fruit" :pin "https://orchard.example"}}
                  :vault {"fruit" {:password "pips"}}
                  :executor {:navigate! (fn [pin _] {:origin pin})
                             :perform! (constantly {:cookie "browser-only"})}}]
      (with-daemon config
        (fn [{:keys [client-address]} socket]
          (with-open [client (HttpClient/newHttpClient)]
            (let [root (str "http://" (.getHostString client-address) ":" (.getPort client-address))
                  send! (fn [route proof]
                          (let [builder (-> (HttpRequest/newBuilder (URI. (str root route)))
                                            (.timeout (Duration/ofSeconds 3)))
                                request (if proof (.POST builder (HttpRequest$BodyPublishers/ofString proof)) builder)
                                response (.send client (.build request) (HttpResponse$BodyHandlers/ofString))]
                            [(.statusCode response) (json/read-json (.body response))]))
                  {:strs [id status]} (agent-call socket
                                                  (json/write-json {:op "request" :action "login" :params {:site "orchard"}}))
                  [challenge-status options] (send! (str "/challenge/" id) nil)
                  proof (auth/assertion phone (get-in options ["publicKey" "challenge"]) ORIGIN)]
              (should= "pending" status)
              (should= 200 challenge-status)
              (should= [200 {"status" "approved"}] (send! (str "/approve/" id) proof))
              (let [result (agent-call socket (json/write-json {:op "status" :id id}))]
                (should= #{"status" "result"} (set (keys result)))
                (should= "approved" (result "status"))
                (should (re-matches #"logged in to orchard \(session s-[A-Za-z0-9_-]+\)" (result "result"))))))))))
    (it "enrolls on a separate bootstrap endpoint and refuses the key immediately after revocation"
    (let [code "fixture-enrollment" phone (auth/create "stella")]
      (with-daemon {:enrollment {:code-hash (integrity/hash-edn code) :expires Long/MAX_VALUE}
                    :clock #(Instant/parse "2027-01-01T12:00:00Z")
                    :policy {["login" "orchard"] {:tier :per-use :ref "fruit" :pin "https://orchard.example"}}}
        (fn [{:keys [broker client-address]} socket]
          (with-open [client (HttpClient/newHttpClient)]
            (let [send! (fn [path origin payload]
                          (if payload
                            (with-open [peer (Socket. "127.0.0.1" (.getPort client-address))]
                              (.setSoTimeout peer 3000)
                              (let [body (integrity/utf8 (json/write-json payload))
                                    head (str "POST " path " HTTP/1.1\r\nHost: approval.example:8443\r\nConnection: close\r\n"
                                              (when origin (str "Origin: " origin "\r\n"))
                                              "Content-Type: application/json\r\nContent-Length: " (alength body) "\r\n\r\n")
                                    out (.getOutputStream peer)]
                                (.write out (integrity/utf8 head))
                                (.write out body)
                                (.flush out)
                                (let [[headers reply] (str/split (slurp (.getInputStream peer)) #"\r\n\r\n" 2)]
                                  [(parse-long (second (re-find #"HTTP/1.1 ([0-9]+)" headers))) (json/read-json reply)])))
                            (let [url (str "http://" (.getHostString client-address) ":" (.getPort client-address) path)
                                  request (.build (HttpRequest/newBuilder (URI. url)))
                                  response (.send client request (HttpResponse$BodyHandlers/ofString))]
                              [(.statusCode response) (json/read-json (.body response))])))
                  input {:code code :label "stella"}]
              (should= 403 (first (send! "/register/options" nil input)))
              (should= 403 (first (send! "/register/options" "https://approval.example" input)))
              (let [[status options] (send! "/register/options" ORIGIN input)
                    proof (auth/attestation phone (get options "publicKey") ORIGIN)]
                (should= 200 status)
                (should= [200 {"status" "registered"}]
                         (send! "/register" ORIGIN {:code code :proof (json/read-json proof)}))
                (should= 403 (first (send! "/register/options" ORIGIN input)))
                (let [id (get (agent-call socket (json/write-json {:op "request" :action "login"
                                                                   :params {:site "orchard"}})) "id")
                      [_ options] (send! (str "/challenge/" id) nil nil)
                      assertion (auth/assertion phone (get-in options ["publicKey" "challenge"]) ORIGIN)]
                  (should= 1 (count (get-in options ["publicKey" "allowCredentials"])))
                  (should (broker/revoke-key! broker (get-in phone [:registration :id])))
                  (let [[_ _ html] (sut/client-response broker ORIGIN "GET" "/activity" {"Host" ["approval.example:8443"]}
                                                         (constantly nil))]
                    (should-contain "Device added" html)
                    (should-contain "Device removed" html)
                    (should= 2 (count (re-seq #">stella<" html)))
                    (should-not-contain (get-in phone [:registration :id]) html)
                    (should= ["2027-01-01T12:00:00Z" "2027-01-01T12:00:00Z"]
                             (mapv :time (filter #(#{:key/registered :key/revoked} (:event %))
                                                (store/audit-events (:conn broker))))))
                  (should= [403 {"status" "refused"}]
                           (send! (str "/approve/" id) ORIGIN (json/read-json assertion)))))))))))
  )

(describe "Approval origin"
  (it "does not serve an approval document or its script at the wrong authority"
    (let [headers {"Host" ["approval.example"] "Origin" [ORIGIN]}]
      (should= 404 (first (sut/client-response nil ORIGIN "GET" "/approval/req-1" headers (constantly nil))))
      (should= 404 (first (sut/client-response nil ORIGIN "GET" "/approval.js" headers (constantly nil))))))

  (it "uses the request authority for a navigation that sends no Origin header"
    (let [headers {"Host" ["approval.example:8443"]}
          [response headers script] (sut/client-response nil ORIGIN "GET" "/approval.js" headers (constantly nil))]
      (should= 200 response)
      (should= "default-src 'self'; frame-ancestors 'none'" (get headers "Content-Security-Policy"))
      (should-contain "navigator.credentials.get" script)))

  (it "rejects a mismatched Origin or ambiguous Host even on the approval authority"
    (let [respond #(first (sut/client-response nil ORIGIN "GET" "/approval.js" % (constantly nil)))]
      (should= 404 (respond {"Host" ["approval.example:8443"] "Origin" ["https://approval.example"]}))
      (should= 404 (respond {"Host" ["approval.example:8443" "approval.example:8443"]})))))

(describe "Approval POST origin refusals"
  (it "rejects bad origins before reading the body and audits only safe fields"
    (with-daemon {:clock #(Instant/parse "2026-12-30T12:00:00Z")}
      (fn [{:keys [broker]} _]
        (doseq [[route origins] [["/approve/req-1" ["null"]]
                                 ["/deny/req-2" [ORIGIN "https://unexpected.example"]]]]
          (let [[status _ body] (sut/client-response broker ORIGIN "POST" route {"Origin" origins}
                                                      #(throw (AssertionError. "unexpected body read")))]
            (should= 403 status)
            (should= {"status" "refused"} (json/read-json body))))
        (should= [{:event :request/refused :id "req-1" :operation "approve" :reason "bad-http-origin"
                   :time "2026-12-30T12:00:00Z"}
                  {:event :request/refused :id "req-2" :operation "deny" :reason "bad-http-origin"
                   :time "2026-12-30T12:00:00Z"}]
                 (store/audit-events (:conn broker))))))

  (it "samples origin refusals once per operation per minute across request IDs"
    (let [now (atom (Instant/parse "2026-12-30T12:00:00Z"))]
      (with-daemon {:clock #(deref now)}
        (fn [{:keys [broker]} _]
          (let [reject! (fn [operation n]
                          (should= 403 (first (sut/client-response broker ORIGIN "POST" (str "/" operation "/req-" n)
                                                                  {"Origin" ["null"]} (constantly nil)))))
                events #(store/audit-events (:conn broker))]
            (doseq [n (range 1 25) operation ["approve" "deny"]] (reject! operation n))
            (should= ["req-1" "req-1"] (mapv :id (events)))
            (swap! now #(.plusSeconds ^Instant % 59))
            (reject! "approve" 25)
            (should= 2 (count (events)))
            (swap! now #(.plusSeconds ^Instant % 1))
            (reject! "approve" 26)
            (should= ["req-1" "req-1" "req-26"] (mapv :id (events)))))))))

(describe "Waiting requests page"
  (it "serves the same headers as approval HTML, including on a navigation with no Origin"
    (with-daemon {:policy {["login" "orchard"] {:tier :per-use :ref "fruit" :pin "https://orchard.example"}}}
      (fn [{:keys [broker]} _]
        (let [id (:id (broker/request! broker "login" {:site "orchard"}))
              headers {"Host" ["approval.example:8443"]}
              get! #(sut/client-response broker ORIGIN "GET" % headers (constantly nil))
              [status list-headers html] (get! "/")]
          (should= 200 status)
          (should= (second (get! (str "/approval/" id))) list-headers)
          (should-contain "Waiting" html)))))

  (it "does not serve the list for a mismatched or ambiguous authority or Origin"
    (let [respond #(first (sut/client-response nil ORIGIN "GET" "/" % (constantly nil)))]
      (doseq [headers [{}
                       {"Host" ["approval.example"]}
                       {"Host" ["approval.example:8443" "approval.example:8443"]}
                       {"Host" ["approval.example:8443"] "Origin" ["https://approval.example"]}
                       {"Host" ["approval.example:8443"] "Origin" [ORIGIN ORIGIN]}]]
        (should= 404 (respond headers)))))

  (it "escapes the broker summary as list text"
    (with-redefs [broker/page-now (constantly 0)
                  broker/waiting-rows (constantly [{:id "req-1" :action "checkout" :params {:site "<orchard> & farm" :max 10}
                                                   :created-at 0 :expires 300000
                                                   :policy {:tier :per-use :pin "https://orchard.example"}}])]
      (let [[_ _ html] (sut/client-response nil ORIGIN "GET" "/" {"Host" ["approval.example:8443"]} (constantly nil))]
        (should-contain "checkout on &lt;orchard&gt; &amp; farm" html)))))

(describe "Administration socket"
  (it "does not accept a revocation from an unprivileged peer"
    (with-daemon {:admin-socket-path :sibling}
      (fn [_ socket]
        (should (Files/exists (.resolveSibling socket "admin") (make-array java.nio.file.LinkOption 0)))
        (when-not (= "root" (System/getProperty "user.name"))
          (should-throw Exception
            (agent-call (.resolveSibling socket "admin") "{\"op\":\"revoke-key\",\"id\":\"stella\"}")))))))

(describe "Backup key administration"
  (it "allows only the root socket peer to request a backup enrollment"
    (let [msg (json/write-json {:op "add-key" :code-hash (integrity/hash-edn "fixture-backup")})]
      (with-daemon {:admin-socket-path :sibling
                    :enrollment {:code-hash (integrity/hash-edn "fixture-enrollment") :expires Long/MAX_VALUE}}
        (fn [_ socket]
          (should= {"error" "invalid request"} (agent-call socket msg))
          (let [admin-path (.resolveSibling socket "admin")]
            (if (= "root" (System/getProperty "user.name"))
              (should= {"status" "unavailable"} (agent-call admin-path msg))
              (should-throw Exception (agent-call admin-path msg))))))))

  (it "does not serve an enrollment code over HTTP"
    (let [headers {"Host" ["approval.example:8443"] "Origin" [ORIGIN]}
          [status _ _] (sut/client-response {} ORIGIN "POST" "/add-key" headers
                                           (fn [] (throw (AssertionError. "unexpected body read"))))]
      (should= 404 status))))

(describe "Local terminal socket"
  (it "approves once using the verifier, without creating a reusable passkey grant"
    (let [user (System/getProperty "user.name")
          config {:agent-user "fixture-agent" :approver-user (when-not (= "root" user) user)
                  :terminal-socket-path :sibling
                  :policy {["login" "orchard"] {:tier :lease :lease-seconds 60 :ref "fruits" :pin "https://orchard.example"}}
                  :vault {"fruits" {:password "fixture"}}
                  :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}}]
      (with-daemon config
        (fn [{:keys [broker]} socket]
          (let [path (.resolveSibling socket "terminal")
                command (fn [op & [secret]]
                          (agent-call path (json/write-json
                                             (cond-> {:op op :id "req-1"} secret (assoc :passphrase secret)))))]
            (terminal/set-passphrase! (.resolveSibling socket "terminal-passphrase") "fixture phrase")
            (broker/request! broker "login" {:site "orchard"})
            (should= {"summary" "log in to orchard" "passkey-duration" "Passkey approval lasts 1 minute."}
                     (command "pending"))
            (should= {"status" "refused"} (command "approve" "wrong phrase"))
            (should= {"status" "approved"} (command "approve" "fixture phrase"))
            (should= {"status" "refused"} (command "approve" "fixture phrase"))
            (should= {:id "req-2" :status "pending"}
                     (broker/request! broker "login" {:site "orchard"}))))))))

(describe "First-passkey page"
  (it "serves a no-store, unframeable setup page only on the configured authority"
    (with-daemon {:enrollment {:code-hash (integrity/hash-edn "fixture-enrollment") :expires Long/MAX_VALUE}}
      (fn [{:keys [client-address]} _]
        (let [request (-> (HttpRequest/newBuilder (URI. (str "http://127.0.0.1:" (.getPort client-address) "/enroll")))
                          (.timeout (Duration/ofSeconds 3)) .build)]
          (with-open [client (HttpClient/newHttpClient)]
            (should= 404 (.statusCode (.send client request (HttpResponse$BodyHandlers/ofString)))))))))

  (it "offers local registration JavaScript without placing the code in a URL or sending it to another origin"
    (let [[status headers html] (sut/enrollment-page ORIGIN "approval.example:8443" "GET" "/enroll")
          [script-status _ script] (sut/enrollment-page ORIGIN "approval.example:8443" "GET" "/enroll.js")]
      (should= 200 status)
      (should= "no-store" (get headers "Cache-Control"))
      (should-contain "frame-ancestors 'none'" (get headers "Content-Security-Policy"))
      (should-contain "/enroll.js" html)
      (should= 200 script-status)
      (should-contain "navigator.credentials.create" script)
      (should-contain "fetch(path" script))))
