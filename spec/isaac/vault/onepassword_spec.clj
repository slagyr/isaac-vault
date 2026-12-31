(ns isaac.vault.onepassword-spec
  (:require [isaac.vault.onepassword :as sut]
            [speclj.core :refer :all]))

(describe "1Password vault adapter"
  (it "resolves only configured field references"
    (let [refs {"fruit-login" {:username "op://private/fruit/user" :password "op://private/fruit/password"}}
          seen (atom nil)
          vault (sut/vault refs (fn [fields _] (reset! seen fields) {:username {:value "peach"} :password {:value "pips"}}))]
      (should= {:username "peach" :password "pips"} (vault "fruit-login"))
      (should= (refs "fruit-login") @seen)
      (should-be-nil (vault "op://private/an-unmapped-item/password"))))

  (it "does not trust incomplete credential payloads"
    (let [vault (sut/vault {"fruit-login" {:password "op://private/fruit/password"}} (constantly {}))]
      (should-throw clojure.lang.ExceptionInfo "vault read failed" (vault "fruit-login"))))
  (it "resolves a fresh one-time code on every read"
    (let [reads (atom [])
          vault (sut/vault {"fruit-login" {:one-time-code "op://private/fruit/code"}}
                           (fn [fields _]
                             (swap! reads conj fields)
                             {:one-time-code {:value (str (count @reads))}}))]
      (should= {:one-time-code "1"} (vault "fruit-login"))
      (should= {:one-time-code "2"} (vault "fruit-login"))
      (should= (repeat 2 {:one-time-code "op://private/fruit/code?attribute=otp"}) @reads)))

  (it "does not accept a code reference that requests the seed"
    (should-throw clojure.lang.ExceptionInfo "invalid vault references"
                  (sut/vault {"fruit-login" {:one-time-code "op://private/fruit/code?attribute=otpseed"}} identity)))
  )
