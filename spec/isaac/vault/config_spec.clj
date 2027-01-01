(ns isaac.vault.config-spec
  (:require [isaac.vault.browser :as browser]
            [isaac.vault.config :as sut]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.onepassword :as onepassword]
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

  (it "rejects a call alias without a key before invoking the adapter"
    (let [policy {["call" "orchard"] {:tier :standing :pin "https://orchard.example" :header "x-api-key" :ref "fixture"}}]
      (with-redefs [sut/read-config! (constantly {:policy policy :onepassword {:references {"fixture" {:password "op://safe/item/password"}}}})
                    onepassword/sdk-resolver (fn [& _] (throw (AssertionError. "adapter was invoked")))]
        (should-throw clojure.lang.ExceptionInfo "invalid broker configuration" (sut/load! "not-read")))))

  (it "loads a call-only config, but does not accept internal transport options from config files"
    (let [policy {["call" "orchard"] {:tier :standing :pin "https://orchard.example" :header "x-api-key" :ref "fixture"}}]
      (with-redefs [sut/read-config! (constantly {:policy policy :onepassword {:references {"fixture" {:key "op://safe/item/key"}}}
                                                :call-transport {:pin "https://elsewhere.example"}})
                    sut/read-private! (constantly (integrity/encode (byte-array 32)))
                    onepassword/sdk-resolver (constantly (fn [_ _] {:key {:value "dummy-credential"}}))]
        (let [cfg (sut/load! "not-read")]
          (should-not (contains? cfg :call-transport))
          (should= {:key "dummy-credential"} ((:vault cfg) "fixture" [:key]))))))

  (it "rejects malformed policy entries with a fixed startup message"
    (doseq [policy [{42 {}} {[] {}} {["call" "orchard" "unexpected"] {}} {["call" "orchard"] "not-a-map"}]]
      (with-redefs [sut/read-config! (constantly {:policy policy})
                    onepassword/sdk-resolver (fn [& _] (throw (AssertionError. "adapter was invoked")))]
        (should-throw clojure.lang.ExceptionInfo "invalid broker configuration" (sut/load! "not-read")))))
  (it "requires well-formed pass digests and a loopback-port setting before opening the vault"
    (doseq [settings [nil {:port 70000 :passes {"runner" (apply str (repeat 64 "1"))}}
                      {:port 8000 :passes {"runner" "plaintext"}} {:port 8000 :passes {}}]]
      (with-redefs [sut/read-config! (constantly {:policy {} :local-address settings})
                    onepassword/sdk-resolver (fn [& _] (throw (AssertionError. "adapter was invoked")))]
        (should-throw clojure.lang.ExceptionInfo "invalid broker configuration" (sut/load! "not-read")))))
  )
