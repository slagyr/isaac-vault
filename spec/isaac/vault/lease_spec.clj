(ns isaac.vault.lease-spec
  (:require [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as sut]
            [isaac.vault.json :as json]
            [speclj.core :refer :all])
  (:import (clojure.lang ExceptionInfo)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.time Instant)))

(def ORIGIN "https://approval.example:8443")
(def LOGIN ["login" "orchard"])
(def LEASE {:tier :lease :lease-seconds 2592000 :ref "fruits" :pin "https://orchard.example"})

(defn- request! [broker] (sut/request! broker "login" {:site "orchard"}))

(defn- approve! [broker phone id]
  (let [challenge (get-in (json/read-json (sut/challenge-options broker id)) ["publicKey" "challenge"])]
    (sut/approve! broker id (auth/assertion phone challenge ORIGIN))))

(describe "Login leases"
  (with clock (atom (Instant/parse "2026-12-21T12:00:00Z")))
  (with phone (auth/create "fixture"))
  (with options {:db-path ":memory:" :approval-origin ORIGIN :credentials [(:registration @phone)]
                 :clock #(deref @clock) :mac-key (byte-array 32) :policy {LOGIN LEASE}
                 :vault {"fruits" {:password "fixture"} "berries" {:password "fixture"}}
                 :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}})

  (it "accepts settings from one second through one year and refuses values outside that range"
    (let [settings #(assoc-in @options [:policy LOGIN :lease-seconds] %)]
      (doseq [seconds [0 31536001]]
        (should-throw ExceptionInfo "invalid broker configuration" (with-open [_ (sut/open! (settings seconds))])))
      (doseq [seconds [1 86401 2592000 31536000]]
        (with-open [broker (sut/open! (settings seconds))]
          (should= "pending" (:status (request! broker)))))))

  (context "with a persisted grant"
    (with db (Files/createTempFile "vault-lease-" ".db" (make-array FileAttribute 0)))
    (with open! (fn [policy] (sut/open! (assoc @options :db-path (str @db) :policy {LOGIN policy}))))
    (after (Files/deleteIfExists @db))

    (it "allows reuse one second before, but not at, 30 days after approval, even across a restart"
      (with-open [broker (@open! LEASE)]
        (let [{:keys [id]} (request! broker)]
          (swap! @clock #(.plusSeconds ^Instant % 12))
          (should= "approved" (approve! broker @phone id))))
      (swap! @clock #(.plusSeconds ^Instant % 2591999))
      (with-open [broker (@open! LEASE)]
        (should= "approved" (:status (request! broker)))
        (swap! @clock #(.plusSeconds ^Instant % 1))
        (should= "pending" (:status (request! broker)))))

    (it "requires fresh approval if the 30-day policy's length, pin, or item changes"
      (with-open [broker (@open! LEASE)]
        (should= "approved" (approve! broker @phone (:id (request! broker)))))
      (doseq [[field value] [[:lease-seconds 86400] [:pin "https://garden.example"] [:ref "berries"]]]
        (with-open [broker (@open! (assoc LEASE field value))]
          (should= "pending" (:status (request! broker))))))

    (it "does not promote a one-minute grant when the site is switched to 30 days"
      (with-open [broker (@open! (assoc LEASE :lease-seconds 60))]
        (should= "approved" (approve! broker @phone (:id (request! broker))))
        (should= "approved" (:status (request! broker))))
      (with-open [broker (@open! LEASE)]
        (should= "pending" (:status (request! broker)))
        (swap! @clock #(.plusSeconds ^Instant % 60))
        (should= "pending" (:status (request! broker)))))
    )
  )
