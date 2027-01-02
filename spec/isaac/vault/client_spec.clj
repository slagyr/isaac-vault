(ns isaac.vault.client-spec
  (:require [isaac.agent.approval.source :as source]
            [isaac.foundation.cli.api :as cli]
            [isaac.foundation.config.api :as config]
            [isaac.vault.client.module :as sut]
            [speclj.core :refer :all]))

(defn- call-with-keys [as-key handler]
  (fn [args] (handler (update-keys args as-key))))

(describe "Isaac integration"
  (it "uses the configured approval origin and exposes only approval source fields"
    (let [called (atom [])
          send! (fn [& args] (swap! called conj (vec args))
                  [200 [{"id" "req-7" "summary" "log in to orchard" "expires" "later"
                         "message" "An agent wants to sign in to orchard once. Approve within 1 minute:"
                         "quiet" false "link" "https://orchard.example/"}]])]
      (should= [{:id "req-7" :summary "log in to orchard"
                 :message "An agent wants to sign in to orchard once. Approve within 1 minute:"
                 :link "https://approve.example:8443/approval/req-7" :quiet false}]
               (source/pending (sut/source "https://approve.example:8443" send!)))
      (should= [["GET" "/pending" nil]] @called)))

  (it "refuses to build a link from a malformed request ID"
    (let [send! (constantly [200 [{"id" "../req-7" "summary" "log in to orchard"}]])]
      (should-throw clojure.lang.ExceptionInfo "invalid request id"
                    (source/pending (sut/source "https://approve.example:8443" send!)))))

  (it "passes the assertion proof through without parsing or modifying it"
    (let [send! (fn [method path proof]
                  (should= ["POST" "/approve/req-19" "  opaque proof\n"] [method path proof])
                  [200 {"status" "approved"}])]
      (should= :approved (source/approve (sut/source "https://approve.example:8443" send!) "req-19" "  opaque proof\n"))))

  (for [[key-form as-key] [["string keys" identity] ["keyword keys" keyword]]]
    (context key-form
      (it "sends only status and request ID to the agent socket"
        (let [call! (fn [socket request]
                      (should= ["/fixture/vault.sock" {:op "status" :id "req-19"}] [socket request])
                      {"status" "pending"})]
          (with-redefs [sut/socket-call! call!]
            (let [tool (sut/status-tool {:socket-path "/fixture/vault.sock"})]
              (should= "{\"status\":\"pending\"}" ((call-with-keys as-key (:handler tool)) {"id" "req-19"}))))))

      (it "requests a typed action on the agent socket without sending arbitrary fields"
        (let [call! (fn [socket request]
                      (should= ["/fixture/vault.sock" {:op "request" :action "checkout" :params {:site "orchard" :max 10}}]
                               [socket request])
                      {"id" "req-19" "status" "pending"})]
          (with-redefs [sut/socket-call! call!
                        config/resolved-slice (constantly "https://approve.example:8443")]
            (let [submit! (call-with-keys as-key (:handler (sut/request-tool {:socket-path "/fixture/vault.sock"})))]
              (should= "Invalid Vault request" (submit! {"action" "login" "site" "orchard" "proof" "unexpected"}))
              (should= (str "{\"id\":\"req-19\",\"status\":\"pending\","
                            "\"approve\":\"https://approve.example:8443/approval/req-19\"}")
                       (submit! {"action" "checkout" "site" "orchard" "max" 10}))))))

      (it "ignores any max on a login and never sends it to the broker"
        (let [call! (fn [_ message]
                      (should= {:op "request" :action "login" :params {:site "fixture"}} message)
                      {"status" "approved"})]
          (with-redefs [sut/socket-call! call!]
            (let [submit! (call-with-keys as-key (:handler (sut/request-tool {})))
                  login {"action" "login" "site" "fixture"}
                  values [nil "" 1 false {:fixture "unused"}]]
              (should= (repeat (count values) "{\"status\":\"approved\"}")
                       (mapv #(submit! (assoc login "max" %)) values))))))

      (it "names required request arguments that are missing, nil, or blank"
        (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
          (let [submit! (call-with-keys as-key (:handler (sut/request-tool {})))]
            (doseq [[field args] [["action" {"site" "fixture"}]
                                  ["site" {"action" "login"}]
                                  ["max" {"action" "checkout" "site" "fixture"}]]]
              (should= (repeat 3 (str "Vault request requires " field))
                       (mapv submit! [args (assoc args field nil) (assoc args field " \n")]))))))

      (it "adds no link to an already approved request"
        (with-redefs [sut/socket-call! (constantly {"id" "req-19" "status" "approved"})
                      config/resolved-slice (constantly "https://approve.example:8443")]
          (should= "{\"id\":\"req-19\",\"status\":\"approved\"}"
                   ((call-with-keys as-key (:handler (sut/request-tool {}))) {"action" "login" "site" "orchard"}))))

      (it "does not link to an untrusted origin or use an invalid ID as a path"
        (let [submit! (call-with-keys as-key (:handler (sut/request-tool {})))
              args {"action" "login" "site" "orchard"}]
          (with-redefs [sut/socket-call! (constantly {"id" "req-19" "status" "pending"})
                        config/resolved-slice (constantly "https://approve.example:8443/other")]
            (should= "{\"id\":\"req-19\",\"status\":\"pending\"}" (submit! args)))
          (with-redefs [sut/socket-call! (constantly {"id" "../req-19" "status" "pending"})
                        config/resolved-slice (constantly "https://approve.example:8443")]
            (should= "{\"id\":\"../req-19\",\"status\":\"pending\"}" (submit! args)))))))

  (it "refuses checkout unless max is a positive whole number in either key form"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [submit! (:handler (sut/request-tool {}))
            checkout {"action" "checkout" "site" "fixture"}]
        (doseq [as-key [identity keyword]]
          (should= (repeat 5 "Invalid Vault request")
                   (mapv #(submit! (update-keys (assoc checkout "max" %) as-key)) [0 -1 1.5 "1" true]))))))

  (it "rejects an unknown status argument rather than ignoring it"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [status! (:handler (sut/status-tool {}))]
        (doseq [as-key [identity keyword]]
          (should= "Invalid Vault status request"
                   (status! (update-keys {"id" "req-19" "extra" "fixture-marker"} as-key)))))))

  (it "does not treat an unknown qualified keyword as a status ID or host key"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [status! (:handler (sut/status-tool {}))]
        (should= "Invalid Vault status request" (status! {:fixture/id "req-19"}))
        (should= "Invalid Vault status request" (status! {"id" "req-19" :fixture/state_dir "fixture-marker"})))))

  (it "does not launch the terminal command with any extra argument"
    (with-redefs [sut/launch! (fn [& _] (throw (AssertionError. "unexpected launch")))]
      (binding [*err* (java.io.StringWriter.)]
        (should= 1 (cli/run :vault {:_raw-args ["approve" "req-7" "extra"]})))))
  )
