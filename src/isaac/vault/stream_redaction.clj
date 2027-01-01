(ns isaac.vault.stream-redaction
  (:require [isaac.vault.integrity :as integrity])
  (:import (java.util ArrayDeque Arrays)))

(def BUFFER_BYTES 16384)

(defn- fold [b] (if (<= 65 b 90) (+ 32 b) b))

(defn- insert-form [nodes form]
  (loop [nodes nodes at 0 letters (seq (integrity/utf8 form))]
    (if (seq letters)
      (let [b (fold (first letters))]
        (if-let [child (get-in nodes [at :next b])]
          (recur nodes child (next letters))
          (let [child (count nodes)]
            (recur (conj (assoc-in nodes [at :next b] child) {:depth (inc (get-in nodes [at :depth]))})
                   child (next letters)))))
      (assoc-in nodes [at :match] (get-in nodes [at :depth])))))

(defn- transition [nodes at b]
  (loop [at at]
    (or (get-in nodes [at :next b])
        (if (zero? at) 0 (recur (get-in nodes [at :fail]))))))

(defn scanner
  "Build a byte automaton for the same ASCII case-insensitive forms as buffered calls."
  [forms]
  (let [nodes (reduce insert-form [{:depth 0 :hold 0 :match 0}] forms)
        queue (doto (ArrayDeque.) (.add 0))]
    (loop [nodes nodes]
      (if-let [at (.poll queue)]
        (let [{:keys [next fail]} (nodes at)]
          (recur (reduce-kv (fn [nodes b child]
                             (.add queue child)
                             (let [{:keys [depth] :as node} (nodes child)
                                   failure (if (zero? at) 0 (transition nodes fail b))]
                               (assoc nodes child
                                      (assoc node :fail failure
                                             :match (max (:match node 0) (get-in nodes [failure :match] 0))
                                             :hold (if (:next node) depth (get-in nodes [failure :hold] 0))))))
                           nodes next)))
        nodes))))

(defn stream [nodes write!]
  {:nodes nodes :write! write! :at (volatile! 0) :held (volatile! 0)
   :buffer (byte-array (+ BUFFER_BYTES (reduce max (map :depth nodes))))})

(defn push! [{:keys [nodes write! at held] ^bytes buffer :buffer} ^bytes piece n]
  (let [end (+ @held n)]
    (System/arraycopy piece 0 buffer @held n)
    (let [node (loop [i @held node @at]
                 (if (= i end) node
                     (let [node (transition nodes node (fold (aget buffer i)))
                           size (long (get-in nodes [node :match]))]
                       (when (pos? size) (Arrays/fill buffer (int (max 0 (- (inc i) size))) (int (inc i)) (byte 32)))
                       (recur (inc i) node))))
          keep (int (min end (get-in nodes [node :hold])))
          ready (- end keep)]
      (vreset! at node)
      (vreset! held keep)
      (when (pos? ready) (write! buffer ready))
      (System/arraycopy buffer ready buffer 0 keep))))

(defn finish! [{:keys [write! held buffer]}]
  (when (pos? @held) (write! buffer @held))
  (vreset! held 0))
