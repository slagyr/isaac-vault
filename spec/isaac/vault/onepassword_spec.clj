(ns isaac.vault.onepassword-spec
  (:require [isaac.vault.onepassword :as sut]
            [speclj.core :refer :all]))

(describe "1Password vault adapter"
  (it "resolves only configured field references"
    (let [refs {"fruit-login" {:username "op://private/fruit/user" :password "op://private/fruit/password"}}
          seen (atom nil)
          vault (sut/vault refs (fn [fields] (reset! seen fields) {:username "peach" :password "pips"}))]
      (should= {:username "peach" :password "pips"} (vault "fruit-login"))
      (should= (refs "fruit-login") @seen)
      (should-be-nil (vault "op://private/an-unmapped-item/password"))))

  (it "does not trust incomplete credential payloads"
    (let [vault (sut/vault {"fruit-login" {:password "op://private/fruit/password"}} (constantly {}))]
      (should-throw clojure.lang.ExceptionInfo "vault read failed" (vault "fruit-login"))))
  )
