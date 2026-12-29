(ns isaac.vault.admin-spec
  (:require [isaac.vault.admin :as sut]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.main :as cli]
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
               (cli/terminal-command! {:root? (constantly root) :terminal? (constantly tty)
                                       :issue-code! (fn [_] (throw (AssertionError. "unexpected issuance")))}
                                      ["add-key"]))))

  (it "sends the broker only the hash and writes the code only to the terminal writer"
    (let [lines (atom [])
          requests (atom [])
          result (atom nil)
          stdout (with-out-str
                   (reset! result (cli/terminal-command! {:root? (constantly true) :terminal? (constantly true)
                                                          :issue-code! #(do (swap! requests conj %) "issued")
                                                          :terminal-line! #(swap! lines conj %)} ["add-key"])))
          [_ code] (re-matches #"One-time passkey registration code: ([A-Za-z0-9_-]{43})" (first @lines))]
      (should code)
      (should= [(integrity/hash-edn code)] @requests)
      (should= "" stdout)
      (should= {:exit 0 :lines []} @result))))
