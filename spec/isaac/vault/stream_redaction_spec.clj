(ns isaac.vault.stream-redaction-spec
  (:require [isaac.vault.call-http :as http]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.stream-redaction :as sut]
            [speclj.core :refer :all])
  (:import (java.io ByteArrayOutputStream)
           (java.nio.charset StandardCharsets)))

(defn- redact [scanner pieces]
  (let [out (ByteArrayOutputStream.)
        stream (sut/stream scanner #(.write out ^bytes % 0 %2))]
    (doseq [piece pieces]
      (let [bytes (integrity/utf8 piece)] (sut/push! stream bytes (alength bytes))))
    (sut/finish! stream)
    (.toString out StandardCharsets/UTF_8)))

(describe "Streaming key blanking"
  (it "blanks every known form at every boundary, without changing the surrounding bytes"
    (let [key "M'&/z+ =<>\"!*~%"
          scanner (sut/scanner (http/key-forms key))]
      (doseq [form (http/key-forms key) i (range (inc (count form)))]
        (should= (str "é:" (apply str (repeat (count form) \space)) "!雪")
                 (redact scanner [(str "é:" (subs form 0 i)) (str (subs form i) "!雪")])))))

  (it "releases everything except a possible prefix immediately, and releases the tail at EOF"
    (let [out (ByteArrayOutputStream.)
          stream (sut/stream (sut/scanner ["needle"]) #(.write out ^bytes % 0 %2))]
      (sut/push! stream (integrity/utf8 "answer nee") 10)
      (should= "answer " (.toString out StandardCharsets/UTF_8))
      (sut/finish! stream)
      (should= "answer nee" (.toString out StandardCharsets/UTF_8))))

  (it "blanks overlapping occurrences"
    (should= "     !" (redact (sut/scanner ["aba" "bab"]) ["ab" "ab" "a!"]))))
