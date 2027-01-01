(ns isaac.vault.approval-length-spec
  (:require [isaac.vault.approval :as approval]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.time Instant)))

(def ORIGIN "https://approval.example:8443")
(def HOST "approval.example:8443")
(def POLICY {:tier :lease :lease-seconds 2592000 :ref "fruit-fixture" :pin "https://orchard.example"})
(def NOW (Instant/parse "2027-01-01T12:00:00Z"))

(defn- http [broker method path origins body]
  (daemon/client-response broker ORIGIN method path {"Host" [HOST] "Origin" origins}
                          #(json/write-json body)))

(defn- proof [phone body]
  (auth/assertion phone (get-in (json/read-json body) ["publicKey" "challenge"]) ORIGIN))

(defn- login! [broker & [params]]
  (broker/request! broker "login" (assoc params :site "orchard")))

(describe "Approval lengths"
  (with phone (auth/create "fixture"))
  (with clock (atom NOW))
  (with service (broker/open! {:db-path ":memory:" :approval-origin ORIGIN :credentials [(:registration @phone)]
                              :mac-key (byte-array 32) :policy {["login" "orchard"] POLICY}
                              :clock #(deref @clock) :vault {"fruit-fixture" {:username "fruit"}}
                              :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}}))
  (after (.close @service))

  (it "refuses a request longer than the site's cap at intake"
    (should= {:error "length not allowed"} (login! @service {:length "1 year"}))
    (should= [] (broker/pending @service)))

  (it "refuses a longer length even when a registered key submits a proof"
    (let [id (:id (login! @service))
          [_ _ options] (http @service "GET" (str "/challenge/" id) nil nil)
          assertion (json/read-json (proof @phone options))]
      (should= 403 (first (http @service "POST" (str "/challenge/" id) [ORIGIN] {:length "year"})))
      (should= 403 (first (http @service "POST" (str "/approve/" id) [ORIGIN] {:length "year" :proof assertion})))
      (should= {:status "pending"} (broker/status @service id))))

  (it "issues a fresh challenge on each browser attempt for the same length"
    (let [id (:id (login! @service))
          challenge #(get-in (json/read-json (last (http @service "POST" (str "/challenge/" id) [ORIGIN] {:length "day"})))
                             ["publicKey" "challenge"])
          first-challenge (challenge)]
      (should (string? first-challenge))
      (should-not= first-challenge (challenge))))

  (it "binds the length even when two options have the same request metadata"
    (with-redefs [integrity/nonce (constantly "same-test-nonce")]
      (let [id (:id (login! @service {:length "30 days"}))
            options #(http @service "POST" (str "/challenge/" id) [ORIGIN] {:length %})
            [status _ day] (options "day")]
        (should= 200 status)
        (should= 200 (first (options "month")))
        (let [assertion (json/read-json (proof @phone day))
              approve #(first (http @service "POST" (str "/approve/" id) [ORIGIN] {:length % :proof assertion}))]
          (should= 403 (approve "month"))
          (should= {:status "pending"} (broker/status @service id))
          (should= 200 (approve "day"))
          (reset! @clock (.plusSeconds NOW 86400))
          (should= "pending" (:status (login! @service)))))))

  (it "only ends from the exact approval origin, and ending twice is harmless"
    (let [id (:id (login! @service))
          [_ _ options] (http @service "GET" (str "/challenge/" id) nil nil)
          end! #(first (http @service %1 (str "/end/" id) %2 nil))]
      (should= "approved" (broker/approve! @service id (proof @phone options)))
      (should= 404 (end! "GET" [ORIGIN]))
      (doseq [origin [nil ["null"] ["https://approval.example"] [ORIGIN ORIGIN]]]
        (should= 403 (end! "POST" origin)))
      (should= "approved" (:status (login! @service)))
      (dotimes [_ 2] (should= 200 (end! "POST" [ORIGIN])))
      (should= "pending" (:status (login! @service)))))

  (it "rejects an otherwise valid End POST delivered at a different authority"
    (let [id (:id (login! @service))]
      (should= "approved" (broker/approve! @service id (proof @phone (broker/challenge-options @service id))))
      (should= 403 (first (daemon/client-response @service ORIGIN "POST" (str "/end/" id)
                                                 {"Host" ["approval.example"] "Origin" [ORIGIN]} (constantly nil))))
      (should= [id] (mapv :id (broker/approved @service)))))

  (it "escapes crew markup wherever humans see the waiting request"
    (let [{:keys [id]} (login! @service {:crew "<b>crew & co</b>"})]
      (doseq [path ["/" (str "/approval/" id)]]
        (let [[status _ body] (http @service "GET" path nil nil)]
          (should= 200 status)
          (should-contain "&lt;b&gt;crew &amp; co&lt;/b&gt;" body)
          (should-not-contain "<b>crew" body)))))

  (it "shows a checkout amount and describes unlisted API calls without repeating the site"
    (let [policy {["checkout" "orchard"] (assoc (dissoc POLICY :lease-seconds) :tier :per-use)
                   ["call" "orchard"] (assoc POLICY :header "X-Api-Key")}]
      (with-open [service (broker/open! (assoc @service :policy policy :db-path ":memory:"
                                                       :approval-origin ORIGIN :credentials [(:registration @phone)]))]
        (doseq [[action params may] [["checkout" {:max 50} "At most $50"] ["call" {} "Make API calls"]]]
          (let [id (:id (broker/request! service action (assoc params :site "orchard")))
                html (last (http service "GET" (str "/approval/" id) nil nil))]
            (should-contain (str "<dt>May</dt><dd>" may "</dd>") html))))))

  (it "loads a pre-upgrade grant with the original expiry and no length field"
    ;; v1 approval envelope and storage shape; no dependency on the new request builder.
    (let [now (.toEpochMilli NOW)
          id (store/next-id! (:conn @service))
          envelope {:id id :action "login" :params (sorted-map :site "orchard")
                    :policy POLICY :origin ORIGIN :expires (+ now 300000) :nonce "prior-envelope"}
          challenge (integrity/hash-edn ["isaac-vault/approval/v1" id "login" (:params envelope)
                                         (:nonce envelope) (:expires envelope) ORIGIN
                                         [:lease 2592000 "fruit-fixture" (:pin POLICY)]])
          body (integrity/encode-edn {:envelope envelope :proof (auth/assertion @phone challenge ORIGIN)
                                      :credential (get-in @phone [:registration :id]) :prior-count 0
                                      :granted-at now :expires-at (+ now 2592000000)})
          tag (integrity/mac (:mac-key @service) ["grant/v1" id "login" "orchard" "active" body])]
      (store/execute! (:conn @service) ["INSERT INTO grants (id,action,site,state,body,tag) VALUES (?,?,?,?,?,?)"
                                       id "login" "orchard" "active" body tag])
      (reset! @clock (.plusSeconds NOW 2591999))
      (should= "approved" (:status (login! @service)))
      (reset! @clock (.plusSeconds NOW 2592000))
      (should= "pending" (:status (login! @service)))))

  (it "lists UTC-day use counts, never the configured reference or a retired approval"
    (let [id (:id (login! @service))
          [_ _ options] (http @service "GET" (str "/challenge/" id) nil nil)
          approved #(last (http @service "GET" "/approved" nil nil))]
      (should= "approved" (broker/approve! @service id (proof @phone options)))
      (should= "approved" (:status (login! @service {:crew "Another crew"})))
      (should-contain "2 today" (approved))
      (should-not-contain "fruit-fixture" (approved))
      (reset! @clock (.plusSeconds NOW 43200))
      (should-contain "0 today" (approved))
      (should (broker/revoke-grant! @service id))
      (should-not-contain "orchard" (approved))))

  (it "consumes a Once approval even if the site permits reusable approvals"
    (let [id (:id (login! @service))
          options (broker/challenge-options @service id "once")]
      (should= "approved" (broker/approve! @service id "once" (proof @phone options)))
      (should= "pending" (:status (login! @service)))))

  (it "keeps an uncollected one-use sign-in visible and closes it when ended"
    (let [closed (atom [])
          executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)
                    :session! (constantly {"cookies" [] "origins" []}) :close! #(swap! closed conj %)}]
      (with-open [service (broker/open! (assoc @service :executor executor :db-path ":memory:"
                                                       :credentials [(:registration @phone)] :approval-origin ORIGIN
                                                       :clock #(deref @clock) :issue-handle! (constantly "s-fixture")))]
        (let [id (:id (login! service))]
          (should= "approved" (broker/approve! service id "once" (proof @phone (broker/challenge-options service id "once"))))
          (should= [id] (mapv :id (broker/approved service)))
          (should= [] @closed)
          (should= 200 (first (http service "POST" (str "/end/" id) [ORIGIN] nil)))
          (should= [{:origin (:pin POLICY)}] @closed)
          (should= {:error "unknown session"} (broker/collect-session! service "s-fixture"))
          (should= [] (broker/approved service))))))

  (it "lists a one-time terminal sign-in while it is open and can end it"
    (let [opts (assoc @service :executor {:navigate! (fn [pin _] {:origin pin}) :guide! (constantly {"ok" true})}
                              :db-path ":memory:" :credentials [(:registration @phone)] :approval-origin ORIGIN
                              :clock #(deref @clock) :issue-handle! (constantly "s-terminal"))]
      (with-open [service (broker/open! opts)]
        (let [id (:id (login! service))]
          (should= "approved" (broker/approve-terminal! service id (constantly true)))
          (should= [id] (mapv :id (broker/approved service)))
          (should= 200 (first (http service "POST" (str "/end/" id) [ORIGIN] nil)))
          (should= {:error "unknown session"} (broker/guide! service "s-terminal" {:op "look"}))
          (should= [] (broker/approved service))))))
  )
