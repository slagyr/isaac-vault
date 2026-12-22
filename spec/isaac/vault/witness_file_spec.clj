(ns isaac.vault.witness-file-spec
  (:require [clojure.java.io :as io]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]
            [isaac.vault.witness :as sut]
            [speclj.core :refer :all])
  (:import (java.io StringReader)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)))

(describe "Witness storage"
  (it "appends validated checkpoints without replacing prior observations and detects an unpublished suffix"
    (let [dir (Files/createTempDirectory "witness-spec-" (make-array FileAttribute 0))
          journal (str (.resolve dir "journal"))
          database (str (.resolve dir "audit"))
          log (atom [])]
      (try
        (spit journal "")
        (with-open [conn (store/open! database)]
          (let [a (store/audit! conn {:event :first})]
            (with-open [reader (StringReader. (str (json/write-json (assoc a :event "audit/checkpoint")) "\n"))]
              (sut/collect-file! reader journal))
            (should= {:ok true} (sut/check-files! database journal #(swap! log conj %)))
            (store/audit! conn {:event :second})
            (should= {:ok false :missing 2} (sut/check-files! database journal #(swap! log conj %)))
            (should= [{:level :warn :event :witness/missing-seq :seq 2}] @log)))
        (finally
          (doseq [f [journal database dir]] (io/delete-file (str f) true)))))))

(describe "Witness integrity"
  (it "alerts when stored bodies change without corresponding digest changes"
    (let [dir (Files/createTempDirectory "witness-spec-" (make-array FileAttribute 0))
          journal (str (.resolve dir "journal"))
          database (str (.resolve dir "audit"))]
      (try
        (with-open [conn (store/open! database)]
          (let [a (store/audit! conn {:event :first})]
            (spit journal (str (json/write-json (assoc a :event "audit/checkpoint")) "\n"))
            (store/execute! conn ["UPDATE audit SET body = ? WHERE seq = 1" "edited"])
            (should= {:ok false :mismatch 1} (sut/check-files! database journal identity))))
        (finally
          (doseq [f [journal database dir]] (io/delete-file (str f) true)))))))
