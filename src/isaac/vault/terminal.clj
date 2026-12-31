(ns isaac.vault.terminal
  (:require [clojure.string :as str]
            [isaac.vault.config :as config]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.request :as request])
  (:import (java.nio.file Files Path StandardCopyOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security MessageDigest)
           (java.util Arrays)
           (javax.crypto SecretKeyFactory)
           (javax.crypto.spec PBEKeySpec)))

(def ITERATIONS 600000)
(def MAX_PASSPHRASE 1024)

(defn valid-passphrase? [value]
  (and (string? value) (<= 1 (count value) MAX_PASSPHRASE)))

(defn- derive-key [^String passphrase ^bytes salt]
  (let [chars (.toCharArray passphrase)
        spec (PBEKeySpec. chars salt ITERATIONS 256)]
    (try
      (.getEncoded (.generateSecret (SecretKeyFactory/getInstance "PBKDF2WithHmacSHA256") spec))
      (finally (.clearPassword spec) (Arrays/fill chars (char 0))))))

(defn set-passphrase! [^Path file passphrase]
  (when-not (valid-passphrase? passphrase) (throw (ex-info "invalid passphrase" {})))
  (let [salt (integrity/nonce)
        digest (integrity/encode (derive-key passphrase (integrity/decode salt)))
        mode (PosixFilePermissions/asFileAttribute config/PRIVATE-FILE)
        staged (Files/createTempFile (.getParent file) ".passphrase-" ".tmp" (into-array FileAttribute [mode]))]
    (try
      (Files/writeString staged (str "pbkdf2-sha256-v1 " salt " " digest) (make-array java.nio.file.OpenOption 0))
      (Files/move staged file (into-array StandardCopyOption [StandardCopyOption/ATOMIC_MOVE
                                                              StandardCopyOption/REPLACE_EXISTING]))
      true
      (finally (Files/deleteIfExists staged)))))

(defn matches? [file passphrase]
  (try
    (when (and file (valid-passphrase? passphrase))
      (let [[version salt digest & extra] (str/split (config/read-private! (str file)) #" ")]
        (and (= "pbkdf2-sha256-v1" version) (nil? extra)
             (every? #(re-matches #"[A-Za-z0-9_-]{43}" (or % "")) [salt digest])
             (MessageDigest/isEqual (derive-key passphrase (integrity/decode salt)) (integrity/decode digest)))))
    (catch Exception _ false)))

(defn- result [error] (if error {:exit 1 :lines [error]} {:exit 0 :lines []}))

(defn- approval-result [status]
  (result (case status
            "approved" nil
            "locked" "terminal approval is locked"
            "approval refused")))

(defn approve-command! [{:keys [terminal? read-passphrase! pending! approve!]} id]
  (cond
    (not (request/id? id)) (result "invalid request id")
    (not (terminal?)) (result "approve needs a terminal")
    :else (let [{:strs [summary passkey-duration status]} (pending! id)]
            (if summary
              (let [^chars secret (read-passphrase! (str summary ". Terminal approval is for this request only. "
                                                         passkey-duration " Approver passphrase: "))]
                (try
                  (approval-result (when secret (approve! id (String. secret))))
                  (finally (when secret (Arrays/fill secret (char 0))))))
              (approval-result status)))))

(defn set-command! [{:keys [root? terminal? read-passphrase! set-passphrase!]}]
  (if-not (and (root?) (terminal?))
    (result "set-passphrase requires a root terminal")
    (let [^chars secret (read-passphrase! "New approver passphrase: ")]
      (try
        (if-not (and secret (<= 1 (alength secret) MAX_PASSPHRASE))
          (result "passphrase not set")
          (let [^chars confirmation (read-passphrase! "Repeat approver passphrase: ")]
            (try
              (result (when-not (and confirmation (Arrays/equals secret confirmation)
                                     (set-passphrase! (String. secret))) "passphrase not set"))
              (finally (when confirmation (Arrays/fill confirmation (char 0)))))))
        (finally (when secret (Arrays/fill secret (char 0))))))))
