(ns isaac.vault.tool-registry-spec
  (:require [cheshire.core :as json]
            [isaac.agent.tool.registry :as tools]
            [isaac.foundation.logger :as log]
            [isaac.foundation.nexus :as nexus]
            [isaac.vault.client.module :as sut]
            [speclj.core :refer :all])
  (:import (java.nio.file Files Path)))

(def SOCKET "/fixture/agent.sock")

(def TURN-ARGS
  {"session_key" "fixture-session"
   "caller_crew" "fixture-caller"
   "turn_cwd" "/fixture/work"
   "request_id" "fixture-turn"
   :progress! (fn [_] (throw (AssertionError. "Vault should not call the progress callback")))})

(defn- execute-for-turn [tool-name factory args]
  (tools/register! (assoc (factory {:socket-path SOCKET}) :name tool-name))
  (:result (tools/execute tool-name (merge args TURN-ARGS) #{tool-name} nil {:timeout-ms 5000})))

(describe "Vault tools called from an Isaac turn"
  (with calls (atom []))

  (around [it]
    (binding [log/*quiet?* true]
      (nexus/-with-nexus {:tool-registry (atom {})}
        (it))))

  (redefs-around [sut/socket-call! (fn [path message]
                                    (swap! @calls conj [path message])
                                    (case (:op message)
                                      "request" {"id" "req-19" "status" "approved"}
                                      "status" {"id" "req-19" "status" "approved"}
                                      "finish" {"session" {"cookies" [] "origins" []} "address" "https://orchard.example/entries"}))])

  (it "requests login without sending turn metadata to the broker"
    (let [result (execute-for-turn "vault__request" sut/request-tool {"action" "login" "site" "orchard"})]
      (should= "{\"id\":\"req-19\",\"status\":\"approved\"}" result)
      (should= [[SOCKET {:op "request" :action "login" :params {:site "orchard"}}]] @@calls)))

  (it "ignores only the reserved host keys, in string or keyword form"
    (let [submit! (:handler (sut/request-tool {:socket-path SOCKET}))
          args {"action" "checkout" "site" "orchard" "max" 10}
          host-keys ["session_key" "caller_crew" "turn_cwd" "request_id" "progress!" "crew" "state_dir"]]
      (doseq [as-key [identity keyword]]
        (let [host-args (zipmap (map as-key host-keys) (repeat "fixture-metadata"))]
          (should= "{\"id\":\"req-19\",\"status\":\"approved\"}" (submit! (merge args host-args)))
          (should= "Invalid Vault request" (submit! (assoc (merge args host-args) (as-key "proof") "unexpected")))))
      (should= (repeat 2 [SOCKET {:op "request" :action "checkout" :params {:site "orchard" :max 10}}])
               @@calls)))

  (it "reads request status without sending turn metadata to the broker"
    (let [result (execute-for-turn "vault__status" sut/status-tool {"id" "req-19"})]
      (should= "{\"id\":\"req-19\",\"status\":\"approved\"}" result)
      (should= [[SOCKET {:op "status" :id "req-19"}]] @@calls)))

  (it "collects a browser session without sending turn metadata to the broker"
    (let [result (execute-for-turn "vault__session" sut/session-tool {"id" "s-1" "op" "finish"})
          {:strs [status path]} (json/parse-string result)
          file (some-> path (Path/of (make-array String 0)))]
      (try
        (should= "session collected" status)
        (should= {"cookies" [] "origins" []} (json/parse-string (Files/readString file)))
        (should= [[SOCKET {:op "finish" :id "s-1"}]] @@calls)
        (finally
          (when file (Files/deleteIfExists file))))))
  )
