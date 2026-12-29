(ns isaac.vault.terminal-spec
  (:require [isaac.vault.main :as cli]
            [isaac.vault.terminal :as sut]
            [speclj.core :refer :all])
  (:import (java.nio.file Files)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

(describe "Terminal approval"
  (it "does not read or send a passphrase from a pipe"
    (let [result (cli/terminal-command! {:terminal? (constantly false)
                                         :read-passphrase! #(throw (AssertionError. "read from a pipe"))
                                         :approve! #(throw (AssertionError. "contacted the broker"))}
                                        ["approve" "req-1"])]
      (should= {:exit 1 :lines ["approve needs a terminal"]} result)))

  (it "rejects arguments before prompting"
    (should= 1 (:exit (cli/terminal-command! {:terminal? #(throw (AssertionError. "checked the terminal"))}
                        ["approve" "req-1" "--passphrase" "fixture"]))))

  (it "reports a locked terminal without prompting for a passphrase"
    (let [ops {:terminal? (constantly true)
               :pending! (constantly {"status" "locked"})
               :read-passphrase! #(throw (AssertionError. "prompted despite the lock"))}]
      (should= {:exit 1 :lines ["terminal approval is locked"]}
               (cli/terminal-command! ops ["approve" "req-1"]))))

  (it "sets a passphrase only from a root terminal"
    (let [runs (atom [])
          ops {:root? (constantly false) :terminal? (constantly true)
               :read-passphrase! (fn [_] (swap! runs conj :prompt) (char-array "fixture"))
               :set-passphrase! (fn [_] (swap! runs conj :set) true)}]
      (should= 1 (:exit (cli/terminal-command! ops ["set-passphrase"])))
      (should= [] @runs)
      (should= 0 (:exit (cli/terminal-command! (assoc ops :root? (constantly true)) ["set-passphrase"])))
      (should= [:prompt :prompt :set] @runs)))

  (it "keeps a private, salted verifier in the broker home and supports rotation"
    (let [home (Files/createTempDirectory "vault-passphrase-" (make-array FileAttribute 0))
          file (.resolve home "terminal-passphrase")]
      (try
        (should-not (sut/matches? file "wrong"))
        (sut/set-passphrase! file "fixture-alpha")
        (let [saved (slurp (str file))]
          (should-not-contain "fixture-alpha" saved)
          (should= "rw-------" (PosixFilePermissions/toString (Files/getPosixFilePermissions file (make-array java.nio.file.LinkOption 0))))
          (should (sut/matches? file "fixture-alpha"))
          (should-not (sut/matches? file "wrong"))
          (sut/set-passphrase! file "fixture-alpha")
          (should-not= saved (slurp (str file))))
        (sut/set-passphrase! file "fixture-bravo")
        (should-not (sut/matches? file "fixture-alpha"))
        (should (sut/matches? file "fixture-bravo"))
        (finally (Files/deleteIfExists file) (Files/delete home)))))

)
