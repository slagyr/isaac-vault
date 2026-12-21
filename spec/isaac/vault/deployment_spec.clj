(ns isaac.vault.deployment-spec
  (:require [isaac.vault.deployment :as sut]
            [speclj.core :refer :all]))

(describe "Vault deployment"
  (it "uses separate accounts and connects only checkpoint stdout to the independent collector"
    (let [jobs (sut/jobs {:agent-user "agent" :broker-user "_broker" :witness-user "_witness"}
                         "/private/example" ["/trusted/vault"])
          [collector broker checker] jobs]
      (should= ["_witness" "_broker" "_witness"] (mapv #(get % "UserName") jobs))
      (should (every? #(get % "RunAtLoad") jobs))
      (should= 0 (get-in broker ["HardResourceLimits" "Core"]))
      (should-contain "/private/example/checkpoints.pipe" (get collector "ProgramArguments"))
      (should-contain "/private/example/checkpoints.pipe" (get broker "ProgramArguments"))
      (should= false (contains? broker "EnvironmentVariables"))
      (should= 60 (get checker "StartInterval"))))

  (it "requires a dedicated tailnet HTTPS handler with no Funnel on the approval port"
    (let [target "approve.example:8443"
          state {"TCP" {"8443" {"HTTPS" true}}
                 "Web" {target {"Handlers" {"/" {"Proxy" "http://127.0.0.1:8100"}}}}}
          valid? #(sut/tailnet-only? % (str "https://" target) 8100)]
      (should (valid? state))
      (should-not (valid? (assoc-in state ["AllowFunnel" target] true)))
      (should-not (valid? (assoc-in state ["AllowFunnel" "elsewhere.example:8443"] true)))
      (should-not (valid? (assoc-in state ["Web" target "Handlers" "/other"] {"Text" "wrong"})))
      (should-not (valid? (assoc-in state ["Web" target "Handlers" "/" "Proxy"] "http://127.0.0.1:8101"))))))

(describe "Private provisioning plan"
  (it "only grants the witness search and database read, never the token or broker config"
    (let [plan (sut/layout {:agent-user "agent" :broker-user "_broker" :witness-user "_witness"} "/private/example")]
      (should= {:owner "_broker" :mode "0700" :acl ["_witness allow search"]}
               (get-in plan [:directories "/private/example/broker"]))
      (should= {:owner "_broker" :mode "0600" :acl ["_witness allow read"]}
               (get-in plan [:files "/private/example/broker/vault.db"]))
      (should= {:owner "_broker" :mode "0600"} (get-in plan [:files "/private/example/broker/token"]))
      (should= {:owner "_witness" :mode "0600" :flags "uappnd"}
               (get-in plan [:files "/private/example/witness/checkpoints.jsonl"]))
      (should= {:owner "root" :mode "0600" :acl ["_broker allow write" "_witness allow read"]}
               (:pipe plan))))

  (it "does not accept a Tailnet-only status if Funnel state is malformed"
    (let [origin "https://approve.example:8443"
          state {"TCP" {"8443" {"HTTPS" true}}
                 "Web" {"approve.example:8443" {"Handlers" {"/" {"Proxy" "http://127.0.0.1:8100"}}}}}]
      (should-not (sut/tailnet-only? (assoc state "AllowFunnel" [true]) origin 8100)))))
