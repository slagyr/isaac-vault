(ns isaac.vault.execution
  (:refer-clojure :exclude [run!])
  (:require [isaac.vault.approval :as approval]
            [isaac.vault.onepassword :as onepassword]
            [isaac.vault.session :as session]))

(def FAILED {:status "failed" :result "execution failed" :reason "execution-failed"})

(defn- record-success! [action site handle]
  {:status "approved"
   :result (str (case action "login" "logged in to " "checkout" "checked out on ")
                site " (session " handle ")")})

(defn run!
  "The executor rechecks the actual frame before filling. When staged, it calls the field
   reader only once the corresponding form is ready. The broker may take ownership of a
   successful login context; other contexts close here. Executor output is not returned."
  ([vault executor issue-handle! job] (run! vault executor issue-handle! job nil))
  ([vault {:keys [navigate! perform! staged? session!] :as executor} issue-handle!
    {:keys [action params ref pin] :as job} retain!]
   (let [context (volatile! nil)
         retained? (volatile! false)]
     (try
       (vreset! context (navigate! pin job))
       (if-not (and (approval/https-origin? pin) (= pin (:origin @context)))
         {:status "failed" :result "origin mismatch" :reason "origin-mismatch"}
         (let [read! (fn [& fields]
                       (or (apply vault ref fields) (throw (ex-info "vault read unavailable" {:failures {}}))))
               secret (if staged? read! (read!))
               handle (issue-handle!)
               result (record-success! action (:site params) handle)]
           (perform! @context (assoc job :handle handle) secret)
           (when (and retain! session! (= "login" action))
             (retain! handle @context result false)
             (vreset! retained? true))
           result))
       (catch Exception e
         (if (contains? (ex-data e) :failures) (assoc FAILED :result onepassword/READ_ANSWER) FAILED))
       (finally
         (when (and @context (not @retained?)) (session/close-context! executor @context)))))))

(defn open-sign-in! [executor issue-handle! {:keys [params pin] :as job} retain!]
  (let [context (volatile! nil)
        retained? (volatile! false)]
    (try
      (vreset! context ((:navigate! executor) pin job))
      (let [handle (issue-handle!)
            result {:status "approved" :result (str "sign-in open for " (:site params) " (session " handle ")")}]
        (retain! handle @context result true)
        (vreset! retained? true)
        result)
      (catch Exception _ FAILED)
      (finally
        (when (and @context (not @retained?)) (session/close-context! executor @context))))))
