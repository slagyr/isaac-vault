(ns isaac.vault.enrollment-spec
  (:require [isaac.vault.authenticator :as auth]
            [isaac.vault.enrollment :as sut]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.store :as store]
            [speclj.core :refer :all]))

(def ORIGIN "https://approve.example:8443")
(def CODE "fixture-code")

(describe "First passkey enrollment"
  (with! conn (store/open! ":memory:"))
  (after (.close @conn))
  (with now (atom 0))
  (with ceremony (sut/open @conn ORIGIN {:code-hash (integrity/hash-edn CODE) :expires 600000} #(deref @now)))

  (it "issues creation options only for the code and verifies an attestation for that origin"
    (should-be-nil (sut/begin! @ceremony "wrong" "stella-phone"))
    (let [key (auth/create "stella-phone")
          options (sut/begin! @ceremony CODE "stella-phone")]
      (should= "refused" (sut/finish! @ceremony CODE (auth/attestation key (get options "publicKey")
                                                                      "https://approve.example")))
      (should= [] (store/active-keys @conn))
      (should= "registered" (sut/finish! @ceremony CODE (auth/attestation key (get options "publicKey") ORIGIN)))
      (should= [(assoc (:registration key) :user-handle (get-in options ["publicKey" "user" "id"]))]
               (store/active-keys @conn))
      (should-be-nil (sut/begin! @ceremony CODE "another-phone"))))

  (it "does not reopen registration when the only key is revoked"
    (let [key (auth/create "stella-phone")
          options (sut/begin! @ceremony CODE "stella-phone")]
      (should= "registered" (sut/finish! @ceremony CODE (auth/attestation key (get options "publicKey") ORIGIN)))
      (should (sut/revoke! @conn "stella-phone"))
      (should-not (sut/revoke! @conn "stella-phone"))
      (should= [] (store/active-keys @conn))
      (should-be-nil (sut/begin! (sut/open @conn ORIGIN {:code-hash (integrity/hash-edn CODE) :expires 600000}
                                        (constantly 0)) CODE "another-phone"))))

  (it "expires a challenge even if the first setup code is still valid"
    (let [key (auth/create "stella-phone")
          options (sut/begin! @ceremony CODE "stella-phone")]
      (reset! @now 300000)
      (should= "refused" (sut/finish! @ceremony CODE (auth/attestation key (get options "publicKey") ORIGIN)))
      (should= [] (store/active-keys @conn)))))
