(ns isaac.vault.leak-scan-spec
  (:require [isaac.vault.leak-scan :as sut]
            [speclj.core :refer :all])
  (:import (java.io ByteArrayInputStream)))

(describe "Token reachability scan"
  (it "finds a token spanning a buffer boundary in a file without parsing its format"
    (let [content (.getBytes (str (apply str (repeat 4094 \x)) "fixture-token" \newline))]
      (should (sut/contains-token? (ByteArrayInputStream. content) "fixture-token"))))

  (it "reports only sanitized locations, not process environment values"
    (should= ["env OP_SERVICE_ACCOUNT_TOKEN" "env OTHER" "launchd environment"]
             (sut/environment-hits "fixture-token"
                                   "fixture-token"
                                   ["isaac --quiet OP_SERVICE_ACCOUNT_TOKEN=fixture-token HOME=/unused"
                                    "helper OTHER=prefix-fixture-token MORE=value"]))))

(describe "Reachable location reports"
  (it "names every environment entry with a matching value even within the same process"
    (should= ["env FIRST" "env SECOND"]
             (sut/environment-hits "fixture-token" "" ["isaac FIRST=fixture-token SECOND=fixture-token"]))))
