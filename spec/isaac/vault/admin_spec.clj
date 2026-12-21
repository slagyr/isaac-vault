(ns isaac.vault.admin-spec
  (:require [isaac.vault.admin :as sut]
            [speclj.core :refer :all]))

(describe "Terminal administration"
  (it "never reaches the broker outside a root terminal"
    (let [revoke (fn [_] (throw (AssertionError. "unexpected revocation")))]
      (doseq [[root tty] [[false true] [true false]]]
        (should= 1 (:exit (sut/revoke-key! {:root? (constantly root) :terminal? (constantly tty) :revoke! revoke}
                                          "stella-phone"))))))

  (it "reports whether the broker revoked the key"
    (let [host {:root? (constantly true) :terminal? (constantly true) :revoke! #{"stella-phone"}}]
      (should= 0 (:exit (sut/revoke-key! host "stella-phone")))
      (should= 1 (:exit (sut/revoke-key! host "unknown"))))))

(describe "Broker-side key administration"
  (it "requires a valid bounded key label or credential ID before calling the broker"
    (let [host {:root? (constantly true) :terminal? (constantly true)
                :revoke! (fn [_] (throw (AssertionError. "unexpected revocation")))}]
      (should= {:exit 1 :lines ["invalid key id"]} (sut/revoke-key! host "invalid key")))))
