(ns isaac.vault.call-broker-spec
  (:require [isaac.vault.api :as api]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as sut]
            [isaac.vault.json :as json]
            [isaac.vault.page :as page]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.time Instant)))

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

  (it "shows the call summary and duration; approval itself never reads or sends the call"
    (with-open [broker (sut/open! @options)]
      (let [{:keys [id]} (invoke! broker {})
            [_ _ html] (page/response broker ORIGIN "GET" (str "/approval/" id) ["approve.example"] nil)]
        (should-contain "make calls to orchard" html)
        (should-contain "Passkey approval lasts 1 minute." html)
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
  )
