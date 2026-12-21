(ns isaac.vault.approval-spec
  (:require [isaac.vault.approval :as sut]
            [isaac.vault.authenticator :as auth]
            [speclj.core :refer :all]))

(def ORIGIN "https://approval.example:8443")
(def ENVELOPE {:id "req-1" :action "login" :params {:site "orchard"} :nonce "fixture"
               :expires 1000 :origin ORIGIN})

(describe "WebAuthn approval"
  (with phone (auth/create "stella"))
  (with verifier (sut/verifier ORIGIN [(:registration @phone)]))
  (with challenge (sut/challenge ENVELOPE))

  (it "verifies a user-verified assertion with the registered public key"
    (let [proof (auth/assertion @phone @challenge ORIGIN)
          verified (sut/verify @verifier @challenge proof 0)]
      (should= "stella" (:label verified))
      (should= 1 (:count verified))))

  (it "rejects a registered credential's nonincreasing signature counter"
    (should= {:reason "bad-counter"}
             (sut/verify @verifier @challenge (auth/assertion @phone @challenge ORIGIN 1 5) 1)))

  (it "handles authenticators that do not implement a counter"
    (let [verified (sut/verify @verifier @challenge (auth/assertion @phone @challenge ORIGIN 0 5) 0)]
      (should= 0 (:count verified))))

  (it "requires user verification, not just user presence"
    (should= {:reason "bad-assertion"}
             (sut/verify @verifier @challenge (auth/assertion @phone @challenge ORIGIN 1 1) 0)))

  (it "binds the approval to the exact configured browser origin"
    (should= {:reason "bad-origin"}
             (sut/verify @verifier @challenge (auth/assertion @phone @challenge "https://approval.example" 1 5) 0)))
  )
