(ns isaac.vault.witness
  (:require [clojure.java.io :as io]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store])
  (:import (java.io Reader)
           (java.nio ByteBuffer)
           (java.nio.channels FileChannel)
           (java.nio.file LinkOption OpenOption Path StandardOpenOption)))

(def MAX_LINE 512)

(defn- checkpoint [line]
  (try
    (let [{:strs [event seq digest] :as row} (json/read-json line)]
      (when (and (= "audit/checkpoint" event) (= 3 (count row)) (pos-int? seq)
                 (string? digest) (re-matches #"[A-Za-z0-9_-]{43}" digest))
        {:seq seq :digest digest}))
    (catch Exception _ nil)))

(defn collect! [^Reader reader append!]
  (let [line (StringBuilder.)]
    (loop [oversized? false]
      (let [ch (.read reader)]
        (cond
          (= -1 ch) nil
          (= 10 ch) (do (when-not oversized? (when-let [row (checkpoint (str line))] (append! row)))
                        (.setLength line 0)
                        (recur false))
          (or oversized? (= MAX_LINE (.length line))) (recur true)
          :else (do (.append line (char ch)) (recur false)))))))

(defn check!
  "Compare independently collected checkpoints with the current chain, in order."
  [witnessed audit log!]
  (let [last-seq (max (or (:seq (last audit)) 0) (or (:seq (last witnessed)) 0))]
    (loop [expected 1 [w & ws] witnessed [a & as] audit]
      (cond
        (and (nil? w) (nil? a) (> expected last-seq)) {:ok true}
        (not= expected (:seq w))
        (do (log! {:level :warn :event :witness/missing-seq :seq expected}) {:ok false :missing expected})
        (or (not= expected (:seq a)) (not= (:digest w) (:digest a))) {:ok false :mismatch expected}
        :else (recur (inc expected) ws as)))))

(defn collect-file! [reader path]
  (let [options (into-array OpenOption [StandardOpenOption/WRITE StandardOpenOption/APPEND LinkOption/NOFOLLOW_LINKS])]
    (with-open [out (FileChannel/open (Path/of ^String path (make-array String 0)) options)]
      (collect! reader (fn [row]
                         (let [buffer (ByteBuffer/wrap (integrity/utf8
                                                        (str (json/write-json (assoc row :event "audit/checkpoint")) "\n")))]
                           (while (.hasRemaining buffer) (.write out buffer))
                           (.force out false)))))))

(defn check-files! [db path alert!]
  (with-open [db (store/open-audit! db) reader (io/reader path :encoding "UTF-8")]
    (let [observed (atom [])]
      (collect! reader #(swap! observed conj %))
      (let [result (check! @observed (store/audit-checkpoints db) alert!)]
        (if-not (:ok result) result
          (let [chain (store/verify-audit db (peek @observed))]
            (if (:ok chain) result {:ok false :mismatch (:entry chain)})))))))
