(ns isaac.vault.client-spec
  (:require [isaac.agent.approval.source :as source]
            [isaac.foundation.cli.api :as cli]
            [isaac.foundation.config.api :as config]
            [isaac.vault.client.module :as sut]
            [speclj.core :refer :all]))

(describe "Isaac integration"
  (it "lists only the request ID and broker summary from the pending client API"
    (let [called (atom [])
          send! (fn [& args] (swap! called conj (vec args))
                  [200 [{"id" "req-7" "summary" "checkout on the moon" "expires" "later"}]])]
      (should= [{:id "req-7" :summary "checkout on the moon"}]
               (source/pending (sut/source send!)))
      (should= [["GET" "/pending" nil]] @called)))

  (it "passes the assertion proof through without parsing or modifying it"
    (let [send! (fn [method path proof]
                  (should= ["POST" "/approve/req-19" "  opaque proof\n"] [method path proof])
                  [200 {"status" "approved"}])]
      (should= :approved (source/approve (sut/source send!) "req-19" "  opaque proof\n"))))

  (it "sends only status and request ID to the agent socket"
    (let [call! (fn [socket request]
                  (should= ["/fixture/vault.sock" {:op "status" :id "req-19"}] [socket request])
                  {"status" "pending"})]
      (with-redefs [sut/socket-call! call!]
        (let [tool (sut/status-tool {:socket-path "/fixture/vault.sock"})]
          (should= "{\"status\":\"pending\"}" ((:handler tool) {"id" "req-19"}))))))

  (it "requests a typed action on the agent socket without sending arbitrary fields"
    (let [call! (fn [socket request]
                  (should= ["/fixture/vault.sock" {:op "request" :action "checkout" :params {:site "orchard" :max 10}}]
                           [socket request])
                  {"id" "req-19" "status" "pending"})]
      (with-redefs [sut/socket-call! call!
                    config/resolved-slice (constantly "https://approve.example:8443")]
        (let [submit! (:handler (sut/request-tool {:socket-path "/fixture/vault.sock"}))]
          (should= "Invalid Vault request" (submit! {"action" "login" "site" "orchard" "proof" "unexpected"}))
          (should= (str "{\"id\":\"req-19\",\"status\":\"pending\","
                        "\"approve\":\"https://approve.example:8443/approval/req-19\"}")
                   (submit! {"action" "checkout" "site" "orchard" "max" 10}))))))

  (it "sends a login with nil max to the broker without max"
    (let [call! (fn [_ message]
                  (should= {:op "request" :action "login" :params {:site "fixture"}} message)
                  {"status" "approved"})]
      (with-redefs [sut/socket-call! call!]
        (let [submit! (:handler (sut/request-tool {}))]
          (should= "{\"status\":\"approved\"}" (submit! {"action" "login" "site" "fixture" "max" nil}))))))

  (it "says max belongs to checkout when login carries a non-nil max"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [submit! (:handler (sut/request-tool {}))
            login {"action" "login" "site" "fixture"}]
        (should= ["Vault max belongs to checkout" "Vault max belongs to checkout"]
                 (mapv #(submit! (assoc login "max" %)) [25 ""])))))

  (it "names required request arguments that are missing, nil, or blank"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [submit! (:handler (sut/request-tool {}))]
        (doseq [[field args] [["action" {"site" "fixture"}]
                              ["site" {"action" "login"}]
                              ["max" {"action" "checkout" "site" "fixture"}]]]
          (should= (repeat 3 (str "Vault request requires " field))
                   (mapv submit! [args (assoc args field nil) (assoc args field " \n")]))))))

  (it "adds no link to an already approved request"
    (with-redefs [sut/socket-call! (constantly {"id" "req-19" "status" "approved"})
                  config/resolved-slice (constantly "https://approve.example:8443")]
      (should= "{\"id\":\"req-19\",\"status\":\"approved\"}"
               ((:handler (sut/request-tool {})) {"action" "login" "site" "orchard"}))))

  (it "does not link to an untrusted origin or use an invalid ID as a path"
    (let [submit! (:handler (sut/request-tool {}))
          args {"action" "login" "site" "orchard"}]
      (with-redefs [sut/socket-call! (constantly {"id" "req-19" "status" "pending"})
                    config/resolved-slice (constantly "https://approve.example:8443/other")]
        (should-not-contain "approve" (submit! args)))
      (with-redefs [sut/socket-call! (constantly {"id" "../req-19" "status" "pending"})
                    config/resolved-slice (constantly "https://approve.example:8443")]
        (should-not-contain "approve" (submit! args)))))

  (it "does not launch the terminal command with any extra argument"
    (with-redefs [sut/launch! (fn [& _] (throw (AssertionError. "unexpected launch")))]
      (binding [*err* (java.io.StringWriter.)]
        (should= 1 (cli/run :vault {:_raw-args ["approve" "req-7" "extra"]})))))
  )
