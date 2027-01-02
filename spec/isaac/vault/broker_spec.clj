(ns isaac.vault.broker-spec
  (:require [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as sut]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.time Instant)))

(def ORIGIN "https://approval.example:8443")
(def POLICY {["login" "orchard"] {:tier :lease :lease-seconds 60 :ref "fruits" :pin "https://orchard.example"}})

(describe "Broker request lifecycle"
  (with clock (atom (Instant/parse "2026-12-21T12:00:00Z")))
  (with phone (auth/create "stella"))
  (with options {:db-path ":memory:" :approval-origin ORIGIN :credentials [(:registration @phone)]
                 :clock #(deref @clock) :mac-key (byte-array 32) :policy POLICY
                 :vault {"fruits" {:password "fixture"}}
                 :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (fn [& _] true)}})

  (it "expires exactly five minutes after creation"
    (with-open [broker (sut/open! @options)]
      (let [{:keys [id]} (sut/request! broker "login" {:site "orchard"})]
        (swap! @clock #(.plusSeconds % 300))
        (should= {:status "expired"} (sut/status broker id))
        (should= [] (sut/pending broker)))))

  (it "allows a denial without granting secret access"
    (with-open [broker (sut/open! @options)]
      (let [{:keys [id]} (sut/request! broker "login" {:site "orchard"})]
        (should= "denied" (sut/deny! broker id))
        (should= {:status "denied"} (sut/status broker id))
        (should= "refused" (sut/approve! broker id "not an assertion")))))

  (it "does not publish an extra approval while the pending cap is full"
    (with-open [broker (sut/open! (assoc @options :max-pending 1))]
      (sut/request! broker "login" {:site "orchard"})
      (should= {:error "too many pending"} (sut/request! broker "login" {:site "orchard"}))
      (should= ["req-1"] (mapv :id (sut/pending broker)))
      (should= {:event :request/throttled :reason "pending-cap" :action "login" :site "orchard"
                :time "2026-12-21T12:00:00Z"}
               (last (store/audit-events (:conn broker))))
      (swap! @clock #(.plusSeconds % 300))
      (should= {:id "req-2" :status "pending"} (sut/request! broker "login" {:site "orchard"}))))

  (it "counts accepted requests by action across sites for a rolling minute"
    (let [other (get POLICY ["login" "orchard"])]
      (with-open [broker (sut/open! (assoc @options :per-action-per-minute 1
                                           :policy (assoc POLICY ["login" "farm"] other
                                                           ["checkout" "farm"] (-> other (assoc :tier :per-use)
                                                                                   (dissoc :lease-seconds)))))]
        (sut/request! broker "login" {:site "orchard"})
        (sut/deny! broker "req-1")
        (swap! @clock #(.plusSeconds % 59))
        (should= {:error "rate limited"} (sut/request! broker "login" {:site "farm"}))
        (should= {:id "req-2" :status "pending"} (sut/request! broker "checkout" {:site "farm" :max 10}))
        (swap! @clock #(.plusSeconds % 1))
        (should= {:id "req-3" :status "pending"} (sut/request! broker "login" {:site "farm"})))))

  (it "carries the terminal strike count and lock across requests and broker restarts"
    (let [db (Files/createTempFile "vault-lock-" ".db" (make-array FileAttribute 0))
          open! #(sut/open! (assoc @options :db-path (str db)))
          wrong! (constantly false)
          never-verify! #(throw (AssertionError. "verified a passphrase while locked"))]
      (try
        (with-open [broker (open!)]
          (let [{:keys [id]} (sut/request! broker "login" {:site "orchard"})]
            (dotimes [_ 4] (should= "refused" (sut/approve-terminal! broker id wrong!)))))
        (with-open [broker (open!)]
          (let [{:keys [id]} (sut/request! broker "login" {:site "orchard"})]
            (should= "locked" (sut/approve-terminal! broker id wrong!))
            (should= "bad-passphrase" (:reason (last (store/audit-events (:conn broker)))))))
        (swap! @clock #(.plusSeconds % 899))
        (with-open [broker (open!)]
          (let [{:keys [id]} (sut/request! broker "login" {:site "orchard"})]
            (should= "locked" (sut/approve-terminal! broker id never-verify!))
            (should= {:status "pending"} (sut/status broker id))
            (swap! @clock #(.plusSeconds % 1))
            (should= "refused" (sut/approve-terminal! broker id wrong!))
            (should= "approved" (sut/approve-terminal! broker id (constantly true)))))
        (finally (Files/deleteIfExists db)))))

  (it "resets consecutive strikes after a correct terminal passphrase"
    (with-open [broker (sut/open! @options)]
      (let [request! #(sut/request! broker "login" {:site "orchard"})
            {:keys [id]} (request!)]
        (dotimes [_ 4] (should= "refused" (sut/approve-terminal! broker id (constantly false))))
        (should= "approved" (sut/approve-terminal! broker id (constantly true)))
        (should= "refused" (sut/approve-terminal! broker (:id (request!)) (constantly false))))))

  (it "never authorizes an unconfigured site"
    (with-open [broker (sut/open! @options)]
      (should= {:error "unknown site"} (sut/request! broker "login" {:site "other"}))
      (should= [] (sut/pending broker))))
  )
