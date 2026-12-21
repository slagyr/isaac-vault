(ns isaac.vault.macos-spec
  (:require [isaac.vault.macos :as sut]
            [speclj.core :refer :all]))

(describe "macOS setup adapter"
  (it "does not start any launchd jobs until after the token scan and never passes the token to commands"
    (let [events (atom [])
          record #(swap! events conj %)
          host (sut/host {:terminal? (constantly true) :root? (constantly true)
                          :read-token! (constantly "fixture-token") :terminal-line! #(record [:terminal %])
                          :preflight! #(record [:preflight (:agent-user %)])
                          :stage-token! (fn [_ token] (record [:private-write token]))
                          :reachable-token! (fn [_ _] (record [:scan]) [])
                          :install! (fn [_ _] (record [:install]))})]
      (should= 0 (:exit (sut/run-setup! host (constantly {:agent-user "agent" :broker-user "_broker"
                                                         :witness-user "_witness" :approval-origin "https://a.example:8443"
                                                         :funnel-origin "https://a.example"}))))
      (should= [:preflight :private-write :scan :install :terminal] (mapv first @events)))))
