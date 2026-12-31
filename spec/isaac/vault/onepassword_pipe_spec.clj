(ns isaac.vault.onepassword-pipe-spec
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [isaac.vault.onepassword :as sut]
            [speclj.core :refer :all])
  (:import (clojure.lang ExceptionInfo)
           (java.io File)))

(def REFS {"fruit" {:password "op://sample-vault/sample-item/field"}})
(def AUTH "fake-auth-marker")
(def MESSAGE (str AUTH " " (get-in REFS ["fruit" :password]) " fake-value-marker"))

(defn- node-path []
  (->> (str/split (System/getenv "PATH") (re-pattern File/pathSeparator))
       (map #(io/file % "node")) (filter #(.canExecute ^File %)) first .getAbsolutePath))

(defn- with-adapter! [source example]
  (let [script (File/createTempFile "vault-adapter-" ".mjs")]
    (try
      (spit script source)
      (let [resolve! (sut/sdk-resolver {:node-path (node-path) :script-path (.getAbsolutePath script)} (constantly AUTH))]
        (example (sut/vault REFS resolve!)))
      (finally (.delete script)))))

(defn- safe-failure [vault]
  (try (vault "fruit") (catch ExceptionInfo e [(.getMessage e) (ex-data e) (.getCause e)])))

(describe "1Password private pipe"
  (it "unwraps the value from an adapter success reply"
    (with-adapter! "import fs from 'node:fs'; fs.readFileSync(0); console.log('{\"password\":{\"value\":\"pips\"}}');"
      #(should= {:password "pips"} (% "fruit"))))

  (it "maps an unknown category to other without retaining the untrusted sidecar data"
    (with-adapter! (str "import fs from 'node:fs'; fs.readFileSync(0); console.log(JSON.stringify({password: {category: "
                        (pr-str MESSAGE) ", message: " (pr-str MESSAGE) "}}));")
      #(should= ["vault read failed" {:failures {:password "other"}} nil] (safe-failure %))))

  (it "distinguishes a dead adapter from an SDK failure"
    (with-adapter! (str "console.error(" (pr-str MESSAGE) "); process.exit(3);")
      #(should= ["vault read failed" {:failures {:password "adapter-failed"}} nil] (safe-failure %)))))
