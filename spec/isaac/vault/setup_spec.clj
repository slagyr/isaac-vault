(ns isaac.vault.setup-spec
  (:require [isaac.vault.setup :as sut]
            [speclj.core :refer :all]))

(def SETTINGS {:agent-user "agent" :broker-user "_broker" :witness-user "_witness"
               :approval-origin "https://approval.example:8443" :funnel-origin "https://approval.example"})

(describe "Vault setup"
  (with calls (atom []))
  (with host {:root? (constantly true) :terminal? (constantly true)
              :read-token! (constantly "fixture-token")
              :preflight! (fn [_] (swap! @calls conj :preflight))
              :write-token! (fn [_ token]
                              (should= "fixture-token" token)
                              (swap! @calls conj :write-token))
              :reachable-token! (fn [_ _] (swap! @calls conj :scan) [])
              :install! (fn [_ code] (should= 43 (count code)) (swap! @calls conj :install))
              :terminal-line! (fn [_] (swap! @calls conj :terminal))})

  (it "does not touch the host when run without root"
    (should= 1 (:exit (sut/setup! (assoc @host :root? (constantly false)) (constantly SETTINGS))))
    (should= [] @@calls))

  (it "refuses piped input before any changes"
    (should= {:exit 1 :lines ["token must be typed at a terminal"]}
             (sut/setup! (assoc @host :terminal? (constantly false)) (constantly SETTINGS)))
    (should= [] @@calls))

  (it "requires a different HTTPS port, including when the Funnel uses explicit 443"
    (doseq [origin ["https://approval.example" "https://approval.example:443" "http://approval.example:8443"]]
      (should= 1 (:exit (sut/setup! @host #(assoc SETTINGS :approval-origin origin)))))
    (should= [] @@calls))

  (it "writes the token before scanning but does not install services while reachable"
    (let [host (assoc @host :reachable-token! (fn [_ _] ["env OP_SERVICE_ACCOUNT_TOKEN" "~agent/.config/op"]))]
      (should= {:exit 1 :lines ["token still reachable by agent: env OP_SERVICE_ACCOUNT_TOKEN"
                               "token still reachable by agent: ~agent/.config/op"]}
               (sut/setup! host (constantly SETTINGS))))
    (should= [:preflight :write-token] @@calls))

  (it "prints the enrollment code only to the terminal after installing"
    (should= {:exit 0 :lines []} (sut/setup! @host (constantly SETTINGS)))
    (should= [:preflight :write-token :scan :install :terminal] @@calls)))

(describe "Safe setup retry"
  (it "discards only its own staging area if a reachable copy prevents installation"
    (let [calls (atom [])
          host {:root? (constantly true) :terminal? (constantly true) :preflight! identity
                :read-token! (constantly "fixture-token") :write-token! (fn [_ _] (swap! calls conj :stage))
                :reachable-token! (fn [_ _] ["env OP_SERVICE_ACCOUNT_TOKEN"])
                :discard-staged! (fn [_] (swap! calls conj :discard))}]
      (should= 1 (:exit (sut/setup! host (constantly SETTINGS))))
      (should= [:stage :discard] @calls))))
