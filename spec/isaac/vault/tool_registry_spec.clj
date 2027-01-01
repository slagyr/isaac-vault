(ns isaac.vault.tool-registry-spec
  (:require [cheshire.core :as json]
            [isaac.agent.llm.api.responses :as responses]
            [isaac.agent.llm.http :as llm-http]
            [isaac.agent.tool.registry :as tools]
            [isaac.foundation.logger :as log]
            [isaac.foundation.nexus :as nexus]
            [isaac.vault.client.module :as sut]
            [speclj.core :refer :all])
  (:import (java.nio.file Files Path)))

(def SOCKET "/fixture/agent.sock")

(def TURN-CONTEXT
  {:session-key "fixture-session"
   :caller-crew "fixture-caller"
   :turn-cwd "/fixture/work"
   :request-id "fixture-turn"
   :progress! (fn [_] (throw (AssertionError. "Vault should not call the progress callback")))})

(defn- execute-for-turn [tool-name factory args]
  (tools/register! (assoc (factory {:socket-path SOCKET}) :name tool-name))
  (:result (tools/execute tool-name args #{tool-name} nil {:timeout-ms 5000} {:host-context TURN-CONTEXT})))

(defn- responses-call []
  (let [item {:type "function_call" :id "fc-1" :name "vault__request"}
        events [{:type "response.output_item.added" :item item}
                {:type "response.output_item.done"
                 :item (assoc item :arguments "{\"action\":\"login\",\"site\":\"fixture\",\"max\":1}")}
                {:type "response.completed" :response {:status "completed"}}]]
    (with-redefs [llm-http/post-sse! (fn [_ _ _ _ process-event initial & _]
                                      (reduce #(process-event %2 %1) initial events))]
      (-> (responses/chat {:model "fixture" :messages []} "fixture" {:simulate-provider "fixture"})
          :tool-calls first))))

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
                                      "click" {"ok" true}
                                      "finish" {"session" {"cookies" [] "origins" []} "address" "https://orchard.example/entries"}))])

  (it "requests login with only the caller crew name from turn metadata"
    (doseq [args [{"action" "login" "site" "fixture"} {:action "login" :site "fixture"}]]
      (should= "{\"id\":\"req-19\",\"status\":\"approved\"}"
               (execute-for-turn "vault__request" sut/request-tool args)))
    (should= (repeat 2 [SOCKET {:op "request" :action "login" :params {:site "fixture" :crew "fixture-caller"}}]) @@calls))

  (it "runs a Responses login with keyword arguments through the tool registry"
    (let [{:keys [name arguments]} (responses-call)]
      (should= {:action "login" :site "fixture" :max 1} arguments)
      (should= "{\"id\":\"req-19\",\"status\":\"approved\"}"
               (execute-for-turn name sut/request-tool arguments))
      (should= [[SOCKET {:op "request" :action "login" :params {:site "fixture" :crew "fixture-caller"}}]] @@calls)))

  (it "passes the requested length and trusted crew, ignoring a crew name supplied by the model"
    (execute-for-turn "vault__request" sut/request-tool
                      {"action" "login" "site" "fixture" "length" "1 day" :caller_crew "model-claim"})
    (should= [[SOCKET {:op "request" :action "login" :params {:site "fixture" :crew "fixture-caller" :length "1 day"}}]]
             @@calls)
    (should= "Invalid Vault request"
             (execute-for-turn "vault__request" sut/request-tool {"action" "login" "site" "fixture" "length" "2 years"})))

  (it "declares only caller-crew for request and no host context for the other tools"
    (should= [:caller-crew] (:context (sut/request-tool {})))
    (doseq [factory [sut/status-tool sut/session-tool sut/call-tool]]
      (should-be-nil (:context (factory {})))))

  (for [[tool factory args message]
        [["request" sut/request-tool {"action" "checkout" :site "fixture" "max" 10}
          {:op "request" :action "checkout" :params {:site "fixture" :max 10 :crew "fixture-metadata"}}]
         ["status" sut/status-tool {:id "req-19"} {:op "status" :id "req-19"}]
         ["session" sut/session-tool {"op" "click" :id "s-1" :on 1} {:op "click" :id "s-1" :on 1}]]]
    (it (str "accepts " tool " with mixed keys and strips host arguments in either form")
      (let [handler (:handler (factory {:socket-path SOCKET}))
            host-keys ["session_key" "caller_crew" "turn_cwd" "request_id" "progress!" "crew" "state_dir"]
            expected (if (= "session" tool) "{\"ok\":true}" "{\"id\":\"req-19\",\"status\":\"approved\"}")]
        (doseq [as-key [identity keyword]]
          (let [host-args (zipmap (map as-key host-keys) (repeat "fixture-metadata"))]
            (should= expected (handler (merge args host-args)))))
        (should= (repeat 2 [SOCKET message]) @@calls))))

  (for [[tool factory args field]
        [["request" sut/request-tool {"action" "login" "site" "fixture" "max" nil} "max"]
         ["status" sut/status-tool {"id" "req-19"} "id"]
         ["session" sut/session-tool {"id" "s-1" "op" "look" "with" nil} "with"]]]
    (it (str "refuses duplicate " tool " arguments without naming or echoing them")
      (let [handler (:handler (factory {:socket-path SOCKET}))
            duplicated (assoc args (keyword field) "fixture-marker")]
        (should= "Duplicate Vault argument" (handler duplicated))
        (should= [] @@calls))))

  (it "rejects a reserved argument supplied in both forms before stripping host metadata"
    (let [status! (:handler (sut/status-tool {}))]
      (should= "Duplicate Vault argument"
               (status! {"id" "req-19" "state_dir" "fixture" :state_dir "fixture-marker"}))
      (should= [] @@calls)))

  (for [[tool factory required descriptions]
        [["request" sut/request-tool ["action" "site"] {"max" "Only for checkout; omit for login."}]
         ["session" sut/session-tool ["id" "op"] {"on" "Only for click, type and fill; otherwise omit."
                                                 "with" "Only for type and fill; otherwise omit."}]]]
    (it (str "describes when to omit optional " tool " arguments")
      (let [parameters (:parameters (factory {}))]
        (should= descriptions (into {} (map (fn [field] [field (get-in parameters [:properties field :description])])
                                           (keys descriptions))))
        (should= required (:required parameters)))))

  (for [[key-form as-key] [["string keys" identity] ["keyword keys" keyword]]]
    (context key-form
      (it "reads request status without sending turn metadata to the broker"
        (let [result (execute-for-turn "vault__status" sut/status-tool {(as-key "id") "req-19"})]
          (should= "{\"id\":\"req-19\",\"status\":\"approved\"}" result)
          (should= [[SOCKET {:op "status" :id "req-19"}]] @@calls)))

      (it "collects a browser session without sending turn metadata to the broker"
        (let [args (update-keys {"id" "s-1" "op" "finish"} as-key)
              result (execute-for-turn "vault__session" sut/session-tool args)]
          (should-contain "session collected" result)
          (let [file (Path/of (get (json/parse-string result) "path") (make-array String 0))]
            (try
              (should= {"cookies" [] "origins" []} (json/parse-string (Files/readString file)))
              (should= [[SOCKET {:op "finish" :id "s-1"}]] @@calls)
              (finally (Files/deleteIfExists file))))))))
  )
