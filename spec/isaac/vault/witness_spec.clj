(ns isaac.vault.witness-spec
  (:require [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.witness :as sut]
            [speclj.core :refer :all])
  (:import (java.io StringReader)))

(defn checkpoint [n] {:seq n :digest (integrity/hash-edn n)})

(describe "Checkpoint witness"
  (it "reports gaps including unpublished suffixes and emits a structured warning"
    (let [log (atom []) result (sut/check! [(checkpoint 1) (checkpoint 2)] (map checkpoint (range 1 5))
                                          #(swap! log conj %))]
      (should= {:ok false :missing 3} result)
      (should= [{:level :warn :event :witness/missing-seq :seq 3}] @log)))

  (it "detects a fork or truncation after recording an independent checkpoint"
    (should= {:ok false :mismatch 1}
             (sut/check! [(checkpoint 1)] [(assoc (checkpoint 1) :digest (integrity/hash-edn 2))] identity))
    (should= {:ok false :mismatch 1} (sut/check! [(checkpoint 1)] [] identity)))

  (it "reports the first interior absence even when a later sequence was witnessed"
    (should= {:ok false :missing 2}
             (sut/check! (map checkpoint [1 3]) (map checkpoint [1 2 3]) identity)))

  (it "retains valid records, ignores non-checkpoint output and discards oversized lines"
    (let [seen (atom []) line (json/write-json (assoc (checkpoint 1) :event "audit/checkpoint"))]
      (sut/collect! (StringReader. (str "hello\n" (apply str (repeat 800 "a")) line "\n" line "\n"))
                    #(swap! seen conj %))
      (should= [(checkpoint 1)] @seen))))
