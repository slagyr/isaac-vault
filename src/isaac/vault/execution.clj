(ns isaac.vault.execution
  (:refer-clojure :exclude [run!])
  (:require [isaac.vault.approval :as approval]))

(defn run!
  "Adapters work in a broker-owned context. perform! must check the pin again in the actual
   destination frame at fill time (including after any further navigation), and throw on failure.
   Its return value is never sent to the agent. close! releases a failed context when provided."
  [vault {:keys [navigate! perform! close!]} issue-handle! {:keys [action params ref pin] :as job}]
  (let [context (volatile! nil)
        success? (volatile! false)]
    (try
      (vreset! context (navigate! pin job))
      (if-not (and (approval/https-origin? pin) (= pin (:origin @context)))
        {:status "failed" :result "origin mismatch" :reason "origin-mismatch"}
        (let [secret (or (vault ref) (throw (ex-info "vault read failed" {})))
              handle (issue-handle!)]
          (perform! @context (assoc job :handle handle) secret)
          (vreset! success? true)
          {:status "approved"
           :result (str (case action "login" "logged in to " "checkout" "checked out on ")
                        (:site params) " (session " handle ")")}))
      (catch Exception _ {:status "failed" :result "execution failed" :reason "execution-failed"})
      (finally
        (when (and close! @context (not @success?))
          (try (close! @context) (catch Exception _ nil)))))))
