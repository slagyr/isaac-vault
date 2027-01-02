(ns isaac.vault.guided-session-spec
  (:require [isaac.vault.activity :as activity]
            [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [isaac.vault.client.module :as client]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.time Instant ZoneOffset)))

(def PIN "https://orchard.example")
(def STATE {"cookies" [{"name" "orchard" "value" "fruit-session-marker"}] "origins" []})
(def ADDRESS (str PIN "/entries"))

(defn- operate! [service op & [args]]
  (api/agent service (json/write-json (merge {:op op :id "s-1"} args))))

(describe "Guided sign-in"
  (with clock (atom (Instant/parse "2026-12-29T12:00:00Z")))
  (with started (atom nil))
  (with closed (atom []))
  (with reads (atom []))
  (with answer (atom {"ok" true}))
  (with service
    (broker/open! {:db-path ":memory:" :approval-origin "https://approve.example:8443"
                   :clock #(deref @clock) :mac-key (byte-array 32) :issue-handle! (constantly "s-1")
                   :policy {["login" "orchard"] {:tier :per-use :ref "orchard" :pin PIN}}
                   :vault (fn [ref fields] (swap! @reads conj [ref fields]) {:one-time-code "789012"})
                   :executor {:navigate! (fn [pin _] (when-let [f @@started] (f)) {:origin pin})
                              :guide! (fn [_ message read!]
                                        (when (= "fill" (:op message)) (read! :one-time-code))
                                        @@answer)
                              :close! #(swap! @closed conj %)}}))
  (before (broker/request! @service "login" {:site "orchard"}))
  (after (.close @service))

  (it "opens only after approval, and obtains a code only when the agent fills it"
    (should= {:error "unknown session"} (operate! @service "look"))
    (should= "approved" (broker/approve-terminal! @service "req-1" (constantly true)))
    (should= "sign-in open for orchard (session s-1)" (:result (broker/status @service "req-1")))
    (should= [] @@reads)
    (operate! @service "fill" {:on 2 :with "one-time-code"})
    (should= [["orchard" #{:one-time-code}]] @@reads))

  (it "includes browser startup in the five-minute window"
    (reset! @started #(swap! @clock (fn [t] (.plusSeconds t 250))))
    (broker/approve-terminal! @service "req-1" (constantly true))
    (swap! @clock #(.plusSeconds % 50))
    (should= {:error "unknown session"} (operate! @service "look"))
    (should= [{:origin PIN}] @@closed))

  (it "audits one look and the resolved label, never agent text or filled values"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (dotimes [_ 2] (operate! @service "look"))
    (reset! @answer {"ok" true "label" "Device name"})
    (should= {"ok" true} (operate! @service "type" {:on 2 :with "my-keyboard-text"}))
    (let [events (filter #(= "sign-in" (namespace (:event %))) (store/audit-events (:conn @service)))]
      (should= [{:event :sign-in/opened :id "req-1" :action "login" :site "orchard" :time "2026-12-29T12:00:00Z"}
                {:event :sign-in/look :id "req-1" :sign-in "s-1" :site "orchard" :time "2026-12-29T12:00:00Z"}
                {:event :sign-in/type :id "req-1" :sign-in "s-1" :site "orchard" :field "Device name"
                 :time "2026-12-29T12:00:00Z"}]
               events)))

  (it "keeps the sign-in open on a premature finish and closes it after handover"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (reset! @answer {"error" "not signed in"})
    (should= {"error" "not signed in"} (operate! @service "finish"))
    (should= [] @@closed)
    (reset! @answer {"session" STATE "address" ADDRESS})
    (should= {"session" STATE "address" ADDRESS} (operate! @service "finish"))
    (should= [{:origin PIN}] @@closed)
    (should= {:error "unknown session"} (operate! @service "look")))

  (it "shows a guided sign-in only after a successful handover"
    (let [lines #(mapv :what (mapcat second (:days (activity/recent (:conn @service) @@clock ZoneOffset/UTC))))]
      (broker/approve-terminal! @service "req-1" (constantly true))
      (should= ["Approved"] (lines))
      (reset! @answer {"error" "not signed in"})
      (operate! @service "finish")
      (should= ["Approved"] (lines))
      (reset! @answer {"session" STATE "address" ADDRESS})
      (operate! @service "finish")
      (should= ["Signed in" "Approved"] (lines))))

  (it "reports a finished sign-in without its handle through the status tool"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (reset! @answer {"session" STATE "address" ADDRESS})
    (operate! @service "finish")
    (with-redefs [client/socket-call! (fn [_ request]
                                      (-> (api/agent @service (json/write-json request)) json/write-json json/read-json))]
      (let [status! (:handler (client/status-tool {}))]
        (should= (repeat 2 {"status" "approved" "result" "sign-in finished"})
                 (mapv (comp json/read-json status!) [{"id" "req-1"} {:id "req-1"}])))))

  (it "reports expiry without requiring the agent to use the handle again"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (swap! @clock #(.plusSeconds % 300))
    (should= {:status "approved" :result "sign-in expired"} (broker/status @service "req-1")))

  (it "does not hand over a sign-in that expires while the handover audit is written"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (reset! @answer {"session" STATE "address" ADDRESS})
    (let [audit! store/audit!]
      (with-redefs [store/audit! (fn [tx entry]
                                  (swap! @clock #(.plusSeconds % 300))
                                  (audit! tx entry))]
        (let [reply (operate! @service "finish")]
          (should= [{:error "unknown session"} {:status "approved" :result "sign-in expired"}]
                   [reply (broker/status @service "req-1")])))))

  (it "reports a closed sign-in without its handle"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (reset! @answer {"error" "not the approved site" "closed" true})
    (operate! @service "look")
    (should= {:status "approved" :result "sign-in closed"} (broker/status @service "req-1")))

  (it "forwards blocked egress notices on ordinary replies and session handover"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (let [notice {"blocked" ["https://assets.example:8443"] "blockedDestinationRedacted" true}]
      (reset! @answer (merge {"ok" true "label" "Continue"} notice))
      (should= (merge {"ok" true} notice) (operate! @service "click" {:on "Continue"}))
      (reset! @answer (merge {"session" STATE "address" ADDRESS} notice))
      (should= (merge {"session" STATE "address" ADDRESS} notice) (operate! @service "finish"))))

  (it "rejects unknown operations, unexpected arguments and invalid field references"
    (broker/approve-terminal! @service "req-1" (constantly true))
    (doseq [[op args] [["script" {}] ["look" {:on "Username"}] ["click" {:on 0}]
                       ["fill" {:on 2 :with "op://bad"}] ["type" {:on 2}]
                       ["finish" {:with "unneeded"}]]]
      (should= {:error "invalid request"} (operate! @service op args)))
    (should= [] @@reads)))

(describe "Guided sign-in framing"
  (it "only permits a handover to exceed the ordinary socket reply size"
    (let [private (PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString "rwx------"))
          dir (Files/createTempDirectory "v-" (into-array FileAttribute [private]))
          socket (str (.resolve dir "agent"))
          database (.resolve dir "state.db")
          value (apply str (repeat 80000 "w"))
          state (assoc STATE "origins" [{"origin" PIN "localStorage" [{"name" "workspace" "value" value}]}])]
      (try
        (with-open [service (daemon/start!
                             {:socket-path socket :db-path (str database) :client-port 0
                              :agent-user (System/getProperty "user.name") :approval-origin "https://approve.example"
                              :mac-key (byte-array 32) :issue-handle! (constantly "s-1")
                              :policy {["login" "orchard"] {:tier :per-use :ref "orchard" :pin PIN}}
                              :vault (constantly nil)
                              :executor {:navigate! (fn [pin _] {:origin pin})
                                         :guide! (fn [_ {:keys [op]} _]
                                                   (if (= op "finish") {"session" state "address" ADDRESS}
                                                       {"page" {"text" value}}))}})]
          (broker/request! (:broker service) "login" {:site "orchard"})
          (broker/approve-terminal! (:broker service) "req-1" (constantly true))
          (should= {"error" "sign-in response too large"} (client/socket-call! socket {:op "look" :id "s-1"}))
          (should= {"session" state "address" ADDRESS} (client/socket-call! socket {:op "finish" :id "s-1"})))
        (finally (Files/deleteIfExists database) (Files/delete dir))))))
