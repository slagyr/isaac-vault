(ns isaac.vault.browser-session-spec
  (:require [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.time Instant)))

(def PIN "https://orchard.example")
(def STATE {"cookies" [{"name" "orchard", "value" "fruit-session-marker"}] "origins" []})
(def COLLECT "{\"op\":\"session\",\"id\":\"s-1\"}")

(describe "Broker browser sessions"
  (with clock (atom (Instant/parse "2026-12-29T12:00:00Z")))
  (with closed (atom []))
  (with options {:db-path ":memory:" :approval-origin "https://approve.example:8443"
                 :clock #(deref @clock) :mac-key (byte-array 32) :issue-handle! (constantly "s-1")
                 :policy {["login" "orchard"] {:tier :per-use :ref "orchard" :pin PIN}}
                 :vault {"orchard" {:username "peach" :password "pips"}}
                 :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (fn [& _] nil)
                            :session! (fn [_] STATE) :close! #(swap! @closed conj %)}})
  (with service (broker/open! @options))
  (before (let [{:keys [id]} (broker/request! @service "login" {:site "orchard"})]
            (broker/approve-terminal! @service id (constantly true))))
  (after (.close @service))

  (it "hands over one session and audits only the request and site"
    (should= {:status "approved" :result "logged in to orchard (session s-1)"} (broker/status @service "req-1"))
    (should= [] @@closed)
    (should= {:session STATE} (api/agent @service COLLECT))
    (should= [{:origin PIN}] @@closed)
    (should= {:error "unknown session"} (api/agent @service COLLECT))
    (should= {:event :session/collected :id "req-1" :site "orchard" :time "2026-12-29T12:00:00Z"}
             (last (store/audit-events (:conn @service)))))

  (it "drops an uncollected session at five minutes"
    (swap! @clock #(.plusSeconds % 300))
    (should= {:error "unknown session"} (api/agent @service COLLECT))
    (should= [{:origin PIN}] @@closed))

  (it "closes uncollected contexts when the broker shuts down"
    (.close @service)
    (should= [{:origin PIN}] @@closed)
    (with-open [restarted (broker/open! @options)]
      (should= {:error "unknown session"} (api/agent restarted COLLECT))))

  (it "rejects malformed collection requests without consuming a session"
    (should= {:error "invalid request"} (api/agent @service "{\"op\":\"session\",\"id\":\"s-1\",\"origin\":\"https://other.example\"}"))
    (should= {:session STATE} (api/agent @service COLLECT))))
