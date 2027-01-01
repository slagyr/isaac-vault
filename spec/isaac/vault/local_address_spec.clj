(ns isaac.vault.local-address-spec
  (:require [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.https-fixture :as https]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.local-address :as sut]
            [speclj.core :refer :all])
  (:import (java.io Closeable)
           (java.net Socket)
           (java.nio.charset StandardCharsets)
           (java.util HexFormat)))

(def PASS "fixture-pass")
(def KEY "orchard-secret")
(def ORIGIN "https://approve.example")
(def PASSES {"runner" (.formatHex (HexFormat/of) (integrity/sha256 (integrity/utf8 PASS)))})

(defn connect [listener]
  (doto (Socket. "127.0.0.1" (:port listener)) (.setSoTimeout 3000)))

(defn send! [^Socket socket text]
  (let [out (.getOutputStream socket)]
    (.write out (integrity/utf8 text))
    (.flush out)))

(defn request! [listener target headers & [body]]
  (with-open [socket (connect listener)]
    (send! socket (str "POST " target " HTTP/1.1\r\nHost: localhost:" (:port listener) "\r\n" headers "\r\n" body))
    (String. (.readAllBytes (.getInputStream socket)) StandardCharsets/UTF_8)))

(defn approve! [service credential]
  (let [id (:id (broker/request! service "call" {:site "fruit"}))
        challenge (get-in (json/read-json (broker/challenge-options service id)) ["publicKey" "challenge"])]
    (should= "approved" (broker/approve! service id (auth/assertion credential challenge ORIGIN)))
    id))

(describe "The vault local address"
  (with recorded (atom []))
  (with response (atom [200 {"Content-Type" "text/plain" "Retry-After" "9" "Set-Cookie" "private=1"} "hello"]))
  (with practice (let [recorded @recorded response @response]
                   (https/start! (fn [exchange]
                                (swap! recorded conj {:headers (into {} (.getRequestHeaders exchange))
                                                      :target (str (.getRequestURI exchange))
                                                      :body (slurp (.getRequestBody exchange))
                                                      :port (.getPort (.getRemoteAddress exchange))})
                                (apply https/send! exchange @response)))))
  (with credential (auth/create "fixture-approver"))
  (with service (broker/open! {:approval-origin ORIGIN :db-path ":memory:" :mac-key (byte-array 32)
                               :credentials [(:registration @credential)] :vault (fn [_ _] {:key KEY})
                               :call-transport {:ssl (https/trust)}
                               :policy {["call" "fruit"] {:tier :standing :ref "fruit" :pin (:origin @practice)
                                                         :header "X-Api-Key" :allowed-calls [["POST" "/fruit"]]
                                                         :forward-headers ["X-Flavor"]}}}))
  (with listener (sut/start! @service {:port 0 :passes PASSES}))
  (after (.close ^Closeable @listener) (.close ^Closeable @service) (.close ^Closeable (:service @practice)))

  (it "rejects a bad pass before policy, origin or approval"
    (should-contain "401" (request! @listener "/unknown/fruit" "Origin: https://page.example\r\n"))
    (should= [] (broker/pending @service))
    (should= [] @@recorded))

  (it "uses the existing approval and strips the pass and cookies"
    (should-contain "{\"error\":\"approval needed\",\"id\":\"req-1\"}"
                    (request! @listener "/fruit/fruit" (str "Authorization: Bearer " PASS "\r\n")))
    (should= [] @@recorded)
    (approve! @service @credential)
    (let [reply (request! @listener "/fruit/fruit?pick=yes"
                          (str "X-Api-Key: " PASS "\r\nCookie: private=2\r\nX-Flavor: tart\r\n"
                               "Content-Type: text/plain\r\nAccept: text/plain\r\nContent-Length: 4\r\n") "body")
          {:keys [headers target body]} (first @@recorded)]
      (should-contain "200" reply)
      (should-contain "0\r\n\r\n" reply)
      (should-contain "Retry-After: 9" reply)
      (should-not-contain "private=1" reply)
      (should= [KEY] (get headers "X-api-key"))
      (should= ["tart"] (get headers "X-flavor"))
      (should= ["identity"] (get headers "Accept-encoding"))
      (should-not-contain PASS (pr-str headers))
      (should-not-contain "private=2" (pr-str headers))
      (should= "/fruit?pick=yes" target)
      (should= "body" body))))
