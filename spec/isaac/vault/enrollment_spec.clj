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


(def BACKUP "fixture-backup-code")
(def REPLACEMENT "fixture-replacement-code")

(defn- proof [key options]
  (auth/attestation key (get options "publicKey") ORIGIN))

(describe "Backup passkey enrollment"
  (with! conn (store/open! ":memory:"))
  (after (.close @conn))
  (with now (atom 0))
  (with ceremony (sut/open @conn ORIGIN {:code-hash (integrity/hash-edn CODE) :expires 600000} #(deref @now)))
  (with tablet (auth/create "stella-tablet"))

  (it "cannot be used to bypass first setup"
    (should= "unavailable" (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP)))
    (should-be-nil (sut/begin! @ceremony BACKUP "stella-phone")))

  (context "with the first key enrolled"
    (before
      (let [phone (auth/create "stella-phone")
            options (sut/begin! @ceremony CODE "stella-phone")]
        (sut/finish! @ceremony CODE (proof phone options))))

    (it "asks for a device name only after accepting the exact terminal code"
      (let [code "012a-Bcde_fGh"
            key (auth/create "spare")]
        (should= "issued" (sut/issue-backup! @ceremony (integrity/hash-edn code)))
        (should-be-nil (sut/begin! @ceremony "012A-BCDE_FGH" nil))
        (should= {"status" "name-required"} (sut/begin! @ceremony code nil))
        (let [attestation (proof key (sut/begin! @ceremony code "spare"))]
          (should= "refused" (sut/finish! @ceremony " 012a-Bcde_fGh " attestation))
          (should= "registered" (sut/finish! @ceremony code attestation)))))

    (it "invalidates both an unused code and the options it already issued"
      (should= "issued" (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP)))
      (let [old-proof (proof @tablet (sut/begin! @ceremony BACKUP "stella-tablet"))]
        (should= "issued" (sut/issue-backup! @ceremony (integrity/hash-edn REPLACEMENT)))
        (should-be-nil (sut/begin! @ceremony BACKUP "stella-tablet"))
        (should= "refused" (sut/finish! @ceremony REPLACEMENT old-proof))
        (let [options (sut/begin! @ceremony REPLACEMENT "stella-tablet")]
          (should= "refused" (sut/finish! @ceremony BACKUP (proof @tablet options)))
          (should= "registered" (sut/finish! @ceremony REPLACEMENT (proof @tablet options))))))

    (it "rejects a finish exactly five minutes after issuance even if options were obtained later"
      (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP))
      (reset! @now 299999)
      (let [options (sut/begin! @ceremony BACKUP "stella-tablet")]
        (should options)
        (reset! @now 300000)
        (should= "refused" (sut/finish! @ceremony BACKUP (proof @tablet options)))
        (should-be-nil (sut/begin! @ceremony BACKUP "stella-tablet"))))

    (it "consumes the code even if capacity becomes available again"
      (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP))
      (let [options (sut/begin! @ceremony BACKUP "stella-tablet")]
        (should= "registered" (sut/finish! @ceremony BACKUP (proof @tablet options)))
        (should (sut/revoke! @conn "stella-phone"))
        (should-be-nil (sut/begin! @ceremony BACKUP "spare"))))

    (it "allows only one of two simultaneous finishes to register"
      (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP))
      (let [ceremony @ceremony
            attestation (proof @tablet (sut/begin! ceremony BACKUP "stella-tablet"))
            start (promise)
            finish #(future @start (sut/finish! ceremony BACKUP attestation))
            a (finish)
            b (finish)]
        (deliver start true)
        (should= ["refused" "registered"] (sort [(deref a 5000 "timeout") (deref b 5000 "timeout")]))
        (should= 2 (count (store/active-keys @conn)))))

    (it "does not keep a backup authorization across broker restarts"
      (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP))
      (let [reopened (sut/open @conn ORIGIN {:code-hash (integrity/hash-edn CODE) :expires 600000} (constantly 0))]
        (should-be-nil (sut/begin! reopened BACKUP "stella-tablet"))
        (should-be-nil (sut/begin! reopened CODE "stella-tablet"))))

    (it "refuses backup enrollment after the only key was revoked"
      (sut/issue-backup! @ceremony (integrity/hash-edn BACKUP))
      (let [options (sut/begin! @ceremony BACKUP "stella-tablet")]
        (should (sut/revoke! @conn "stella-phone"))
        (should= "refused" (sut/finish! @ceremony BACKUP (proof @tablet options)))
        (should= "unavailable" (sut/issue-backup! @ceremony (integrity/hash-edn REPLACEMENT)))))))
