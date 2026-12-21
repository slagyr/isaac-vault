(ns isaac.vault.api-spec
  (:require [isaac.vault.api :as sut]
            [isaac.vault.broker :as broker]
            [speclj.core :refer :all]))

(describe "Broker wire API"
  (it "decodes a typed agent request"
    (with-redefs [broker/request! (fn [b action params] [b action params])]
      (should= [:broker "checkout" {:site "orchard" :max 50}]
               (sut/agent :broker "{\"op\":\"request\",\"action\":\"checkout\",\"params\":{\"site\":\"orchard\",\"max\":50}}"))))

  (it "rejects duplicate and trailing JSON rather than selecting one interpretation"
    (should= {:error "invalid request"} (sut/agent nil "{\"op\":\"status\",\"op\":\"request\"}"))
    (should= {:error "invalid request"} (sut/agent nil "{} {}")))

  (it "does not surface downstream exception messages"
    (with-redefs [broker/status (fn [& _] (throw (ex-info "sensitive details" {})))]
      (should= {:error "broker unavailable"} (sut/agent nil "{\"op\":\"status\",\"id\":\"req-1\"}"))))

  (it "does not expose a registration endpoint"
    (should= [404 {:error "not found"}] (sut/client nil "POST" "/register" nil)))

  (it "serves the assertion options without re-encoding the publicKey payload as a string"
    (with-redefs [broker/challenge-options (constantly "{\"publicKey\":{\"challenge\":\"abc\"}}")]
      (should= [200 {"publicKey" {"challenge" "abc"}}] (sut/client :broker "GET" "/challenge/req-1" nil))))
  )
