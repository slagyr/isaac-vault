(ns isaac.vault.call-spec
  (:require [isaac.vault.call :as sut]
            [isaac.vault.request :as request]
            [speclj.core :refer :all]))

(describe "Named HTTPS calls"
  (it "asks for permission to make calls to the site"
    (should= "make calls to orchard" (request/summary (request/validate "call" {:site "orchard"}))))

  (it "preserves the exact origin-form request target and separates the raw path for policy"
    (should= {:method "PATCH" :target "/v1/%6F?name=../&id=7" :path "/v1/%6F" :body "{\"done\":true}"}
             (sut/prepare {:method "PATCH" :path "/v1/%6F?name=../&id=7" :body {"done" true}})))

  (it "rejects ambiguous request targets without echoing them"
    (doseq [path ["https://elsewhere.example/" "//elsewhere.example/" "\\elsewhere" "/a\\b" "/a#b"
                  "/a/../b" "/a/./b" "/a/%2e./b" "/a/%252e/b" "/a%2fb" "/a%5Cb" "/a%0Ab"
                  "/a\nb" "/a%23b" "/a%3fb" "/a b" "/a%" "/a%FF" "/a\u0085b"]]
      (should= {:error "invalid path"} (sut/prepare {:method "GET" :path path}))))

  (it "checks method and exact raw path without query or decoding"
    (let [policy {:allowed-calls [["PATCH" "/a%62"]]}]
      (should (sut/allowed? policy (sut/prepare {:method "PATCH" :path "/a%62?extra=ok"})))
      (should-not (sut/allowed? policy (sut/prepare {:method "PATCH" :path "/ab"})))
      (should-not (sut/allowed? policy (sut/prepare {:method "GET" :path "/a%62"})))
      (should-not (sut/allowed? {:allowed-calls []} (sut/prepare {:method "GET" :path "/"})))
      (should (sut/allowed? {} (sut/prepare {:method "GET" :path "/"})))))

  (it "refuses invalid methods and caps the serialized JSON body"
    (should= {:error "invalid method"} (sut/prepare {:method "CONNECT" :path "/"}))
    (should= {:error "invalid body"} (sut/prepare {:method "PATCH" :path "/" :body "not JSON"}))
    (should= {:error "invalid body"}
             (sut/prepare {:method "POST" :path "/" :body [(apply str (repeat 17000 "é"))]}))
    (should= nil (:body (sut/prepare {:method "GET" :path "/" :body " \n"}))))

  (it "rejects unsafe operator settings with no fallback"
    (let [valid {:tier :lease :lease-seconds 60 :ref "vault-alias" :pin "https://orchard.example"
                 :header "Authorization" :prefix "Bearer "}]
      (should (sut/policy? valid))
      (doseq [bad [{:pin "http://orchard.example"} {:pin "https://orchard.example/path"}
                   {:header "Host"} {:header "content-length"} {:header "proxy-authorization"}
                   {:header "content-type"} {:header "accept-encoding"} {:header "X-Bad\r\n"} {:prefix "bad\n"}
                   {:prefix nil} {:allowed-calls nil} {:allowed-calls [["PATCH" "/a?q=1"]]}
                   {:allowed-calls [["PATCH" "/a/%2e%2e"]]} {:calls-per-minute 0} {:extra true}]]
        (should-not (sut/policy? (merge valid bad))))))
  (it "accepts optional header names but rejects credentials, hop-by-hop fields and duplicate spellings"
    (let [policy {:tier :standing :pin "https://orchard.example" :ref "fruit" :header "X-Key"}]
      (should (sut/policy? (assoc policy :forward-headers ["X-Flavor"])))
      (doseq [headers [nil ["X-Key"] ["Authorization"] ["Origin"] ["Accept-Encoding"] ["Cookie"]
                       ["Connection"] ["X-Flavor" "x-flavor"] ["Bad\r\nHeader"]]]
        (should-not (sut/policy? (assoc policy :forward-headers headers))))))
  )
