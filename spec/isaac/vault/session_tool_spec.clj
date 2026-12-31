(ns isaac.vault.session-tool-spec
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [isaac.vault.client.module :as sut]
            [speclj.core :refer :all])
  (:import (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute PosixFilePermissions)))

(def STATE {"cookies" [{"name" "voyage", "value" "ship-session-marker"}], "origins" []})

(describe "Vault session tool"
  (it "writes fresh owner-only Playwright storage files without returning their contents"
    (with-redefs [sut/socket-call! (fn [path request]
                                   (should= ["/fixture/agent.sock" {:op "finish" :id "s-1"}] [path request])
                                   {"session" STATE "address" "https://orchard.example/entries"})]
      (let [collect! (:handler (sut/session-tool {:socket-path "/fixture/agent.sock"}))
            replies (repeatedly 2 #(collect! {"id" "s-1" "op" "finish"}))
            paths (mapv #(Path/of (get (json/parse-string %) "path") (make-array String 0)) replies)]
        (try
          (should= 2 (count (set paths)))
          (doseq [[path reply] (map vector paths replies)]
            (should= #{"path" "status" "address"} (set (keys (json/parse-string reply))))
            (should-not (str/includes? reply "ship-session-marker"))
            (should= "rw-------" (PosixFilePermissions/toString
                                   (Files/getPosixFilePermissions path (make-array LinkOption 0))))
            (should= STATE (json/parse-string (Files/readString path))))
          (finally (doseq [path paths] (Files/deleteIfExists path)))))))

  (it "tells the agent only the blocked origin, never a request path or query"
    (with-redefs [sut/socket-call! (constantly {"ok" true "blocked" ["https://assets.example:8443"
                                                                  "https://assets.example/path?query=x"]
                                               "blockedDestinationRedacted" true})]
      (let [click! (:handler (sut/session-tool {}))]
        (should= {"ok" true "blocked" ["https://assets.example:8443"] "blockedDestinationRedacted" true}
                 (json/parse-string (click! {"id" "s-1" "op" "click" "on" "Continue"}))))))

  (it "omits nil and blank arguments that the sign-in operation does not use"
    (let [calls (atom [])
          guide! (:handler (sut/session-tool {}))]
      (with-redefs [sut/socket-call! (fn [_ message]
                                      (swap! calls conj message)
                                      (case (:op message)
                                        "look" {"page" {}}
                                        "click" {"ok" true}
                                        "finish" {"error" "not signed in"}))]
        (should= ["{\"page\":{}}" "{\"ok\":true}" "{\"error\":\"not signed in\"}"]
                 (mapv guide! [{"id" "s-1" "op" "look" "on" "" "with" nil}
                               {"id" "s-1" "op" "click" "on" 1 "with" " \t"}
                               {"id" "s-1" "op" "finish" "on" nil "with" ""}]))
        (should= [{:id "s-1" :op "look"} {:id "s-1" :op "click" :on 1} {:id "s-1" :op "finish"}]
                 @calls))))

  (it "names a nonblank unused argument without showing its value or calling the broker"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [guide! (:handler (sut/session-tool {}))]
        (should= ["Vault sign-in does not use on" "Vault sign-in does not use with" "Vault sign-in does not use on"]
                 (mapv guide! [{"id" "s-1" "op" "look" "on" "fixture-marker"}
                               {"id" "s-1" "op" "click" "on" 1 "with" "fixture-marker"}
                               {"id" "s-1" "op" "finish" "on" 1}])))))

  (it "names required sign-in arguments that are missing, nil, or blank"
    (with-redefs [sut/socket-call! (fn [& _] (throw (AssertionError. "unexpected broker call")))]
      (let [guide! (:handler (sut/session-tool {}))]
        (doseq [[field args] [["id" {"op" "look"}]
                              ["op" {"id" "s-1"}]
                              ["on" {"id" "s-1" "op" "click"}]
                              ["with" {"id" "s-1" "op" "type" "on" 1}]
                              ["with" {"id" "s-1" "op" "fill" "on" 1}]]]
          (should= (repeat 3 (str "Vault sign-in requires " field))
                   (mapv guide! [args (assoc args field nil) (assoc args field " \n")]))))))

  (it "passes the fixed vault-read answer through to the agent"
    (let [reply {"error" "the vault could not read that value; try again"}]
      (with-redefs [sut/socket-call! (constantly reply)]
        (let [fill! (:handler (sut/session-tool {}))]
          (should= (json/generate-string reply) (fill! {"id" "s-1" "op" "fill" "on" 1 "with" "password"}))))))

  (it "does not forward an unrecognized reply or exception text"
    (let [collect! (:handler (sut/session-tool {}))]
      (with-redefs [sut/socket-call! (constantly {"error" "ship-session-marker"})]
        (should= "Vault sign-in unavailable" (collect! {"id" "s-1" "op" "finish"})))
      (with-redefs [sut/socket-call! (fn [& _] (throw (ex-info "ship-session-marker" {})))]
        (should= "Vault sign-in unavailable" (collect! {"id" "s-1" "op" "finish"}))))))
