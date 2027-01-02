(ns isaac.vault.call-broker-spec
  (:require [clojure.edn :as edn]
            [isaac.vault.api :as api]
            [isaac.vault.approval :as approval]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as sut]
            [isaac.vault.call-http :as http]
            [isaac.vault.https-fixture :as https]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.json :as json]
            [isaac.vault.page :as page]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.time Instant)))

(def ORIGIN "https://approve.example")
(def POLICY {:tier :lease :lease-seconds 60 :pin "https://orchard.example" :ref "test-alias" :header "x-api-key"
             :allowed-calls [["PATCH" "/v1/tasks"]]})
(def CALL {:op "call" :site "orchard" :method "PATCH" :path "/v1/tasks?id=7" :body {:done true}})

(defn invoke! [broker fields] (api/agent broker (json/write-json (merge CALL fields))))

(defn approve! [broker key id]
  (let [challenge (get-in (json/read-json (sut/challenge-options broker id)) ["publicKey" "challenge"])]
    (sut/approve! broker id (auth/assertion key challenge ORIGIN))))

(describe "Calls and their approval lifecycle"
  (with clock (atom (Instant/parse "2026-12-31T12:00:00Z")))
  (with phone (auth/create "fixture-key"))
  (with reads (atom []))
  (with options {:db-path ":memory:" :approval-origin ORIGIN :credentials [(:registration @phone)]
                 :clock #(deref @clock) :mac-key (byte-array 32) :policy {["call" "orchard"] POLICY}
                 :vault (fn [ref fields] (swap! @reads conj [ref fields]) {:key "sample-credential"})})

  (it "reuses the same pending request even when the approval cap is full and does not fetch a key"
    (with-open [broker (sut/open! (assoc @options :max-pending 1 :per-action-per-minute 1))]
      (let [pending {:id "req-1" :status "pending"}]
        (should= pending (invoke! broker {}))
        (should= pending (invoke! broker {:path "/v1/tasks?id=8" :body "{}"}))
        (should= pending (sut/request! broker "call" {:site "orchard"}))
        (should= [] @@reads))))

  (it "shows the configured call without a query or a duplicated maximum; approval never sends the call"
    (with-open [broker (sut/open! @options)]
      (let [{:keys [id]} (invoke! broker {})
            [_ _ html] (page/response broker ORIGIN "GET" (str "/approval/" id) ["approve.example"] nil)]
        (should-contain "<dt>May</dt><dd><ul class=\"call-rules\" role=\"list\"><li>PATCH /v1/tasks</li></ul></dd>" html)
        (should-not-contain "?id=7" html)
        (should-not-contain "Site maximum:" html)
        (should= "approved" (approve! broker @phone id))
        (should= {:status "approved"} (sut/status broker id))
        (should= [] @@reads))))

  (it "does not accept headers, malformed inputs, or calls outside policy even before approval"
    (with-open [broker (sut/open! @options)]
      (should= {:error "invalid request"} (invoke! broker {:headers {"x-test" "never"}}))
      (should= {:error "invalid path"} (invoke! broker {:path "//elsewhere.example"}))
      (should= {:error "call not allowed"} (invoke! broker {:method "DELETE"}))
      (should= [] (sut/pending broker))
      (should= [] @@reads)))

  (it "reuses historical proof verification across unchanged call reservations and claims"
    (with-open [broker (sut/open! @options)]
      (let [verifications (atom 0)
            verify approval/verify
            reserve #(sut/prepare-stream! broker "orchard" {:method "PATCH" :path "/v1/tasks"} "runner")]
        (invoke! broker {})
        (with-redefs [approval/verify (fn [& args] (swap! verifications inc) (apply verify args))]
          (should= "approved" (approve! broker @phone "req-1"))
          (let [verified @verifications]
            (should (pos? verified))
            (dotimes [_ 4]
              (let [{:keys [intent grant]} (reserve)
                    stop! (fn [])]
                (should= "req-1" (:id grant))
                (should (sut/claim-stream! broker intent grant stop! (volatile! nil)))
                (sut/finish-stream! broker stop!)))
            (should= verified @verifications))))))

  (it "rechecks an authenticated row and the registered key when either changes after verification"
    (let [registration (:registration @phone)
          options (assoc @options :credentials [] :enrollment {:code-hash (integrity/hash-edn "fixture") :expires Long/MAX_VALUE})]
      (with-open [broker (sut/open! options)]
        (let [db (:conn broker)
              lookup #(sut/request! broker "call" {:site "orchard"})
              present {:id "req-1" :status "approved"}]
          (store/enroll-key! db registration)
          (lookup)
          (should= "approved" (approve! broker @phone "req-1"))
          (should= present (lookup))
          (let [{:keys [id action site state body tag]} (first (store/query db ["SELECT * FROM grants"]))
                set-row! #(store/execute! db ["UPDATE grants SET body = ?, tag = ? WHERE id = ?" %1 %2 id])
                moved (-> body edn/read-string (assoc-in [:envelope :nonce] "different-nonce") integrity/encode-edn)
                new-tag (integrity/mac (:mac-key broker) ["grant/v1" id action site state moved])]
            (set-row! body "not-the-tag")
            (should= "pending" (:status (lookup)))
            (set-row! moved new-tag)
            (should= "pending" (:status (lookup)))
            (set-row! body tag)
            (should= present (lookup)))
          (let [replacement (:registration (auth/create "replacement"))]
            (store/execute! db ["UPDATE approver SET cose = ? WHERE id = ?" (:cose replacement) (:id registration)])
            (should= "pending" (:status (lookup))))))))

  (it "starts a fresh request at lease expiry or after grant revocation"
    (with-open [broker (sut/open! @options)]
      (should= "req-1" (:id (invoke! broker {})))
      (should= "approved" (approve! broker @phone "req-1"))
      (should (sut/revoke-grant! broker "req-1"))
      (should= "req-2" (:id (invoke! broker {})))
      (should= "approved" (approve! broker @phone "req-2"))
      (swap! @clock #(.plusSeconds % 60))
      (should= {:id "req-3" :status "pending"} (invoke! broker {}))
      (should= [] @@reads)))

  (it "refuses call config that could send to an unverified origin"
    (should-throw clojure.lang.ExceptionInfo "invalid broker configuration"
                  (sut/open! (assoc @options :policy {["call" "orchard"] (assoc POLICY :pin "http://example.invalid")}))))

  (it "separates call and approval limits, limits only this site, and leaves bodies and queries out of audit"
    (let [hits (atom [])
          {:keys [origin service]} (https/start! (fn [exchange]
                                                   (swap! hits conj (.getFirst (.getRequestHeaders exchange) "x-api-key"))
                                                   (https/send! exchange 204 {} nil)))
          settings (assoc POLICY :pin origin :calls-per-minute 1 :tier :standing)
          settings (dissoc settings :lease-seconds)
          options (assoc @options :call-transport {:ssl (https/trust)} :per-action-per-minute 1
                         :policy {["call" "orchard"] settings ["call" "garden"] settings})]
      (with-open [_ service broker (sut/open! options)]
        (invoke! broker {})
        (approve! broker @phone "req-1")
        (let [call #(invoke! broker {:path "/v1/tasks?never-audit-query" :body {:marker "never-audit-body"}})]
          (should= 204 (:code (call)))
          (should= {:error "call rate limited"} (call))
          (swap! @clock #(.plusSeconds % 3))
          (should= {:error "rate limited"} (invoke! broker {:site "garden"}))
          (should= ["sample-credential"] @hits)
          (should= {:event :call/answered :site "orchard" :method "PATCH" :path "/v1/tasks" :code 204
                    :time "2026-12-31T12:00:00Z"}
                   (first (filter #(= :call/answered (:event %)) (store/audit-events (:conn broker)))))
          (let [audit (pr-str (store/audit-events (:conn broker)))]
            (doseq [value ["sample-credential" "never-audit-query" "never-audit-body"]]
              (should-not-contain value audit)))
          (swap! @clock #(.plusSeconds % 57))
          (should= 204 (:code (call)))
          (should= {:id "req-2" :status "pending"} (invoke! broker {:site "garden"}))
          (approve! broker @phone "req-2")
          (should= 204 (:code (invoke! broker {:site "garden"})))
          (should= 3 (count @hits))))))

  (it "stops at the send boundary if the grant is revoked while reading the key"
    (let [hits (atom 0)
          {:keys [origin service]} (https/start! #(do (swap! hits inc) (https/send! % 200 {} "ok")))
          b (atom nil)
          options (assoc @options :policy {["call" "orchard"] (assoc POLICY :pin origin)}
                         :call-transport {:ssl (https/trust)}
                         :vault (fn [_ _] (sut/revoke-grant! @b "req-1") {:key "sample-credential"}))]
      (with-open [_ service broker (sut/open! options)]
        (reset! b broker)
        (invoke! broker {})
        (approve! broker @phone "req-1")
        (should= {:error "call not authorized"} (invoke! broker {}))
        (should= 0 @hits))))

  (it "rejects an old approval when the operator changes call policy across a restart"
    (let [path (Files/createTempFile "vault-call-policy-" ".db" (make-array FileAttribute 0))
          options (assoc @options :db-path (str path))]
      (try
        (with-open [broker (sut/open! options)]
          (invoke! broker {})
          (approve! broker @phone "req-1"))
        (with-open [broker (sut/open! (assoc-in options [:policy ["call" "orchard"] :header] "x-different-key"))]
          (should= {:id "req-2" :status "pending"} (invoke! broker {}))
          (should= [] @@reads))
        (finally (Files/deleteIfExists path)))))

  (it "invalidates a standing grant when its passkey is revoked"
    (let [settings (-> POLICY (assoc :tier :standing) (dissoc :lease-seconds))
          registration (:registration @phone)]
      (with-open [broker (sut/open! (assoc @options :policy {["call" "orchard"] settings} :credentials []
                                           :enrollment {:code-hash (integrity/hash-edn "fixture") :expires Long/MAX_VALUE}))]
        (store/enroll-key! (:conn broker) registration)
        (invoke! broker {})
        (should= "approved" (approve! broker @phone "req-1"))
        (should (enrollment/revoke! (:conn broker) (:id registration)))
        (should= {:id "req-2" :status "pending"} (invoke! broker {}))
        (should= [] @@reads))))

  (it "consumes a per-use approval only once, even on parallel calls"
    (let [hits (atom 0)
          {:keys [origin service]} (https/start! #(do (swap! hits inc) (https/send! % 200 {} "ok")))
          settings (-> POLICY (assoc :pin origin :tier :per-use) (dissoc :lease-seconds))]
      (with-open [_ service broker (sut/open! (assoc @options :policy {["call" "orchard"] settings}
                                                     :call-transport {:ssl (https/trust)}))]
        (invoke! broker {})
        (approve! broker @phone "req-1")
        (let [go (promise)
              calls (vec (repeatedly 2 #(future @go (invoke! broker {}))))]
          (deliver go true)
          (should= 1 (count (filter #(= 200 (:code %)) (map #(deref % 5000 nil) calls))))
          (should= 1 @hits)))))

  (it "admits no more than four calls at once and frees slots after a reply"
    (let [hold (promise) send-count (atom 0) full (promise)]
      (with-redefs [http/send! (fn [_ _ _ authorize! _]
                                 (when (authorize!)
                                   (when (= 4 (swap! send-count inc)) (deliver full true))
                                   (deref hold 4000 nil)
                                   {:code 200}))]
        (with-open [broker (sut/open! @options)]
          (invoke! broker {})
          (approve! broker @phone "req-1")
          (let [running (vec (repeatedly 4 #(future (invoke! broker {}))))]
            (try
              (should= true (deref full 3000 false))
              (should= {:error "calls busy"} (invoke! broker {}))
              (finally (deliver hold true)))
            (should= [200 200 200 200] (mapv #(:code (deref % 4000 nil)) running))
            (should= 200 (:code (invoke! broker {})))
            (should= 1 (count @@reads)))))))

  (it "stops when an expired value cannot be refreshed and never exposes a failing reader's diagnostic"
    (let [value (atom {:key "sample-credential"})
          hits (atom 0)
          errors (java.io.ByteArrayOutputStream.)
          err System/err
          {:keys [origin service]} (https/start! #(do (swap! hits inc) (https/send! % 200 {} "ok")))
          opts (assoc @options :policy {["call" "orchard"] (assoc POLICY :pin origin :lease-seconds 7200)}
                      :call-transport {:ssl (https/trust)}
                      :vault (fn [_ _] (or @value (throw (ex-info "sample-credential" {:secret "sample-credential"})))))]
      (with-open [_ service broker (sut/open! opts) stream (java.io.PrintStream. errors)]
        (invoke! broker {})
        (approve! broker @phone "req-1")
        (should= 200 (:code (invoke! broker {})))
        (reset! value nil)
        (swap! @clock #(.plusSeconds % 3600))
        (try
          (System/setErr stream)
          (should= {:error "call key unavailable"} (invoke! broker {}))
          (finally (System/setErr err)))
        (should= 1 @hits)
        (should-contain "onepassword/read-failed" (str errors))
        (should-not-contain "sample-credential" (str errors))
        (should-not-contain "sample-credential" (pr-str (store/audit-events (:conn broker)))))))

  (it "uses local terminal approval for only one call, even on a standing policy"
    (let [hits (atom 0)
          {:keys [origin service]} (https/start! #(do (swap! hits inc) (https/send! % 200 {} "ok")))
          settings (-> POLICY (assoc :pin origin :tier :standing) (dissoc :lease-seconds))]
      (with-open [_ service broker (sut/open! (assoc @options :policy {["call" "orchard"] settings}
                                                     :call-transport {:ssl (https/trust)}))]
        (invoke! broker {})
        (should= "approved" (sut/approve-terminal! broker "req-1" (constantly true)))
        (should= 0 @hits)
        (should= 200 (:code (invoke! broker {})))
        (should= {:id "req-2" :status "pending"} (invoke! broker {}))
        (sut/approve-terminal! broker "req-2" (constantly true))
        (swap! @clock #(.plusSeconds % 300))
        (should= {:id "req-3" :status "pending"} (invoke! broker {}))
        (should= 1 @hits))))
  )
