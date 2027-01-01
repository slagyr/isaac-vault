(ns isaac.vault.call-tool-spec
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [isaac.foundation.config.api :as config]
            [isaac.vault.client.module :as sut]
            [speclj.core :refer :all]))

(def ARGS {:site "orchard" "method" "PATCH" :path "/tasks?id=7"})
(def MESSAGE {:op "call" :site "orchard" :method "PATCH" :path "/tasks?id=7"})

(describe "The Vault call tool"
  (with calls (atom []))
  (with reply (atom {"code" 200 "content-type" "application/json" "body" "{}" "unexpected" "discard"}))
  (redefs-around [config/resolved-slice (constantly "https://approve.example")
                  sut/socket-call! (fn [_ message] (swap! @calls conj message) @@reply)])

  (it "registers the call factory in the module manifest"
    (should= 'isaac.vault.client.module/call-tool
             (get-in (edn/read-string (slurp "modules/isaac.vault/resources/isaac-manifest.edn"))
                     [:isaac.agent/tools :vault/call :factory])))

  (it "normalizes argument names, omits blank bodies, and returns only the projected response"
    (let [handler (:handler (sut/call-tool {}))]
      (doseq [body [nil "" "   \t"]]
        (should= (dissoc @@reply "unexpected")
                 (json/parse-string (handler (assoc ARGS :body body :request_id "metadata")))))
      (should= (repeat 3 MESSAGE) @@calls)))

  (it "sends object or array bodies without changing their structure"
    (let [handler (:handler (sut/call-tool {}))]
      (doseq [body [{"items" [1 2]} ["fixture"]]] (handler (assoc ARGS "body" body)))
      (should= (map #(assoc MESSAGE :body %) [{"items" [1 2]} ["fixture"]]) @@calls)))

  (it "refuses wrong arguments by name only and never opens the socket"
    (let [handler (:handler (sut/call-tool {}))]
      (should= "Vault call does not use headers" (handler (assoc ARGS :headers "bad value")))
      (should= "Invalid Vault method" (handler (assoc ARGS "method" ["bad value"])))
      (should= "Invalid Vault body" (handler (assoc ARGS :body 1)))
      (should= "Vault call requires path" (handler (dissoc ARGS :path)))
      (should= "Duplicate Vault argument" (handler (assoc ARGS "site" "different")))
      (should= [] @@calls)))

  (it "returns a pending request with the configured approval link for both tools"
    (reset! @reply {"status" "pending" "id" "req-1"})
    (let [pending (assoc @@reply "approve" "https://approve.example/approval/req-1")]
      (should= pending (json/parse-string ((:handler (sut/call-tool {})) ARGS)))
      (should= pending (json/parse-string ((:handler (sut/request-tool {})) {:action "call" :site "orchard" :max ""})))
      (should= [MESSAGE {:op "request" :action "call" :params {:site "orchard"}}] @@calls)))

  (it "treats a lost socket response as uncertain and does not resubmit"
    (let [counted (atom 0)]
      (with-redefs [sut/socket-call! (fn [& _] (swap! counted inc) (throw (ex-info "never echo this" {})))]
        (should= {"error" "Vault reply unavailable; call may have gone through"}
                 (json/parse-string ((:handler (sut/call-tool {})) ARGS)))
        (should= 1 @counted))))
  )
