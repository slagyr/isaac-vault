(ns isaac.vault.config-spec
  (:require [isaac.vault.config :as sut]
            [isaac.vault.integrity :as integrity]
            [speclj.core :refer :all])
  (:import (java.nio.file Files)
           (java.nio.file.attribute PosixFilePermissions)))

(describe "Broker configuration"
  (it "reads a single EDN map from the broker's private directory"
    (let [private (PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString "rwx------"))
          dir (Files/createTempDirectory "vault-config-" (into-array java.nio.file.attribute.FileAttribute [private]))
          path (.resolve dir "config.edn")]
      (try
        (spit (str path) "{:agent-user \"worker\"}")
        (Files/setPosixFilePermissions path (PosixFilePermissions/fromString "rw-------"))
        (should= {:agent-user "worker"} (sut/read-config! (str path)))
        (spit (str path) "{} {}")
        (should-throw clojure.lang.ExceptionInfo "invalid config" (sut/read-config! (str path)))
        (Files/setPosixFilePermissions path (PosixFilePermissions/fromString "rw-r--r--"))
        (should-throw clojure.lang.ExceptionInfo "file must be private and broker-owned" (sut/read-config! (str path)))
        (finally (Files/deleteIfExists path) (Files/delete dir)))))

  (it "requires a provisioned executor factory rather than booting an untrusted default"
    (should-throw clojure.lang.ExceptionInfo "invalid executor factory" (sut/executor! nil)))
  )
