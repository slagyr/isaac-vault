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

(describe "Backup key terminal command"
  (it "does not contact the broker when the caller is not root or has no terminal"
    (doseq [[root tty] [[false true] [true false]]]
      (should= {:exit 1 :lines ["add-key requires a root terminal"]}
               (sut/add-key! {:root? (constantly root) :terminal? (constantly tty)
                              :issue-code! (fn [] (throw (AssertionError. "unexpected issuance")))}))))

  (it "writes the code only to the terminal writer"
    (let [lines (atom [])
          code (apply str (repeat 43 "x"))
          result (atom nil)
          stdout (with-out-str
                   (reset! result (sut/add-key! {:root? (constantly true) :terminal? (constantly true)
                                                 :issue-code! (constantly {"status" "issued" "code" code})
                                                 :terminal-line! #(swap! lines conj %)})))]
      (should= "" stdout)
      (should= {:exit 0 :lines []} @result)
      (should= [(str "One-time passkey registration code: " code)] @lines))))
