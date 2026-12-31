(ns isaac.vault.config-spec
  (:require [isaac.vault.browser :as browser]
            [isaac.vault.config :as sut]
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
  (it "tells operators how to migrate browser configuration with old selectors"
    (let [private (PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString "rwx------"))
          dir (Files/createTempDirectory "vault-browser-config-" (into-array java.nio.file.attribute.FileAttribute [private]))]
      (try
        (should-throw clojure.lang.ExceptionInfo #"delete :credentials, :one-time-code and :success"
                      (browser/executor {:node-path "/usr/bin/true" :script-path "/usr/bin/true" :private-root (str dir)
                                         :sites {"orchard" {:path "/login" :success "#done"}}}))
        (finally (Files/delete dir)))))
  )
