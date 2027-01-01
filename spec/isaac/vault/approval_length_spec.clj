(ns isaac.vault.approval-length-spec
  (:require [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.grants :as grants]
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

  (it "refuses a proof for one day reused as approval for a month"
    (let [id (:id (login! @service {:length "30 days"}))
          [status _ options] (http @service "POST" (str "/challenge/" id) [ORIGIN] {:length "day"})]
      (should= 200 status)
      (let [assertion (json/read-json (proof @phone options))
            approve #(first (http @service "POST" (str "/approve/" id) [ORIGIN] {:length % :proof assertion}))]
        (should= 403 (approve "month"))
        (should= {:status "pending"} (broker/status @service id))
        (should= 200 (approve "day"))
        (reset! @clock (.plusSeconds NOW 86400))
        (should= "pending" (:status (login! @service))))))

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

  (it "escapes crew markup wherever humans see the waiting request"
    (let [{:keys [id]} (login! @service {:crew "<b>crew & co</b>"})]
      (doseq [path ["/" (str "/approval/" id)]]
        (let [[status _ body] (http @service "GET" path nil nil)]
          (should= 200 status)
          (should-contain "&lt;b&gt;crew &amp; co&lt;/b&gt;" body)
          (should-not-contain "<b>crew" body)))))

  (it "loads a pre-upgrade grant with the original expiry and no length field"
    ;; v1 approval envelope and storage shape; no dependency on the new request builder.
    (let [now (.toEpochMilli NOW)
          envelope {:id (store/next-id! (:conn @service)) :action "login" :params (sorted-map :site "orchard")
                    :policy POLICY :origin ORIGIN :expires (+ now 300000) :nonce "prior-envelope"}
          hash-edn (requiring-resolve 'isaac.vault.integrity/hash-edn)
          challenge (hash-edn ["isaac-vault/approval/v1" (:id envelope) "login" (:params envelope)
                               (:nonce envelope) (:expires envelope) ORIGIN [:lease 2592000 "fruit-fixture" (:pin POLICY)]])]
      (grants/issue-and-claim! (:conn @service) (:mac-key @service) envelope (auth/assertion @phone challenge ORIGIN)
                               {:credential (get-in @phone [:registration :id]) :prior-count 0} now)
      (reset! @clock (.plusSeconds NOW 2591999))
      (should= "approved" (:status (login! @service)))
      (reset! @clock (.plusSeconds NOW 2592000))
      (should= "pending" (:status (login! @service)))))
  )
