(ns isaac.vault.execution-spec
  (:require [isaac.vault.execution :as sut]
            [speclj.core :refer :all]))

(def ORIGIN "https://orchard.example")
(def JOB {:action "login" :params {:site "orchard"} :ref "fruits" :pin ORIGIN})
(def FIXTURE {:username "peach" :password "pips"})

(describe "Executing with a secret"
  (it "does not read credentials or fill after cross-origin navigation"
    (let [vault (fn [_] (throw (AssertionError. "must not read")))
          executor {:navigate! (fn [_ _] {:origin "https://grove.example"})}]
      (should= {:status "failed" :result "origin mismatch" :reason "origin-mismatch"}
               (sut/run! vault executor (constantly "s-1") JOB))))

  (it "returns a broker-issued handle, not the executor's output"
    (let [filled (atom nil)
          vault {"fruits" FIXTURE}
          executor {:navigate! (fn [_ _] {:origin ORIGIN})
                    :perform! (fn [_ _ secret] (reset! filled secret) {:cookies "do-not-forward"})}]
      (should= {:status "approved" :result "logged in to orchard (session s-1)"}
               (sut/run! vault executor (constantly "s-1") JOB))
      (should= FIXTURE @filled)))
  )
