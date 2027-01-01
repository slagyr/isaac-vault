(ns isaac.vault.local-wire
  (:require [clojure.string :as str]
            [isaac.vault.call :as call]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json])
  (:import (java.io ByteArrayOutputStream EOFException InputStream OutputStream)
           (java.nio.charset StandardCharsets)))

(def MAX_LINE 8192)
(def MAX_HEADERS 64)
(def MAX_BODY (* 32 1024 1024))

(defn reject! [code error] (throw (ex-info error {:code code :error error})))

(defn line! [^InputStream in limit]
  (let [buffer (ByteArrayOutputStream.)]
    (loop [n 0]
      (let [b (.read in)]
        (cond
          (= -1 b) (throw (EOFException.))
          (= 13 b) (if (= 10 (.read in)) (.toString buffer StandardCharsets/US_ASCII)
                       (reject! 400 "invalid request"))
          (or (>= n limit) (not (or (= b 9) (<= 32 b 126)))) (reject! 400 "invalid request")
          :else (do (.write buffer b) (recur (inc n))))))))

(defn read-head! [in]
  (let [request (line! in MAX_LINE)
        fields (loop [headers {} n 0]
                 (let [line (line! in MAX_LINE)]
                   (if (empty? line) headers
                       (let [[name value] (str/split line #":" 2)]
                         (when-not (and (< n MAX_HEADERS) value (call/header-name? name))
                           (reject! 400 "invalid request"))
                         (recur (update headers (str/lower-case name) (fnil conj []) (str/trim value)) (inc n))))))]
    {:request request :headers fields}))

(defn connection-fields [headers]
  (into #{} (map (comp str/lower-case str/trim)) (mapcat #(str/split % #"," -1) (get headers "connection"))))

(defn body-length [headers maximum]
  (let [length (get headers "content-length")
        transfer (get headers "transfer-encoding")
        encodings (get headers "content-encoding")]
    (when (or (contains? headers "expect") (contains? headers "upgrade")
              (contains? (connection-fields headers) "upgrade")
              (and encodings (not= ["identity"] (mapv str/lower-case encodings)))
              (and transfer (or length (not= ["chunked"] (mapv str/lower-case transfer))))
              (and length (not (and (= 1 (count length)) (re-matches #"[0-9]{1,10}" (first length))))))
      (reject! 400 "invalid request framing"))
    (let [n (if length (parse-long (first length)) 0)]
      (when (> n maximum) (reject! 413 "request too large"))
      (if transfer :chunked n))))

(defn- copy-n! [^InputStream in ^OutputStream out n ^bytes buffer touch!]
  (loop [remaining n]
    (when (pos? remaining)
      (let [read (.read in buffer 0 (int (min remaining (alength buffer))))]
        (when (neg? read) (throw (EOFException.)))
        (touch!)
        (.write out buffer 0 read)
        (recur (- remaining read))))))

(defn read-body! [in length maximum touch!]
  ;; Stage only a bounded body. This also lets a dedicated reader observe disconnects while
  ;; the response is silent, without contending with an upstream writer for the input stream.
  (when (or (= :chunked length) (pos? length))
    (let [out (ByteArrayOutputStream. 8192) buffer (byte-array 8192)]
      (if (= :chunked length)
        (loop [total 0]
          (let [line (line! in 16)]
            (when-not (re-matches #"[0-9a-fA-F]{1,8}" line) (reject! 400 "invalid request framing"))
            (let [n (Long/parseLong line 16)]
              (when (> (+ total n) maximum) (reject! 413 "request too large"))
              (when (pos? n) (copy-n! in out n buffer touch!))
              (when-not (= "" (line! in 0)) (reject! 400 "invalid request framing"))
              (when (pos? n) (recur (+ total n))))))
        (copy-n! in out length buffer touch!))
      (.toByteArray out))))

(def REASON {200 "OK" 400 "Bad Request" 401 "Unauthorized" 403 "Forbidden" 413 "Content Too Large"
             429 "Too Many Requests" 502 "Bad Gateway" 503 "Service Unavailable"})

(defn- text! [^OutputStream out text] (.write out (integrity/utf8 text)))

(defn head! [^OutputStream out code headers framing]
  (text! out (str "HTTP/1.1 " code " " (get REASON code "Response") "\r\nConnection: close\r\n" framing
                  (apply str (map (fn [[name value]] (str name ": " value "\r\n")) headers)) "\r\n"))
  (.flush out))

(defn write-error! [^OutputStream out code error id]
  (let [body (integrity/utf8 (json/write-json (cond-> (array-map :error error) id (assoc :id id))))]
    (head! out code {"Content-Type" "application/json"} (str "Content-Length: " (alength body) "\r\n"))
    (.write out body)
    (.flush out)
    (alength body)))

(defn chunk! [^OutputStream out ^bytes bytes n]
  (text! out (str (Integer/toHexString n) "\r\n"))
  (.write out bytes 0 n)
  (text! out "\r\n")
  (.flush out))

(defn end! [^OutputStream out] (text! out "0\r\n\r\n") (.flush out))
