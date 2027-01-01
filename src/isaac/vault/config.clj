(ns isaac.vault.config
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [isaac.vault.browser :as browser]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.onepassword :as onepassword])
  (:import (java.io PushbackReader StringReader)
           (java.nio.file Files LinkOption Path StandardOpenOption)
           (java.nio.file.attribute PosixFilePermissions)))

(def NO-FOLLOW (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
(def PRIVATE-DIR (PosixFilePermissions/fromString "rwx------"))
(def PRIVATE-FILE (PosixFilePermissions/fromString "rw-------"))

(defn read-private! [^String value]
  (let [path (.normalize (.toAbsolutePath (Path/of value (make-array String 0))))
        parent (.getParent path)
        user (System/getProperty "user.name")]
    (when-not (and (Files/isDirectory parent NO-FOLLOW) (Files/isRegularFile path NO-FOLLOW)
                   (= user (.getName (Files/getOwner path NO-FOLLOW)) (.getName (Files/getOwner parent NO-FOLLOW)))
                   (= PRIVATE-FILE (Files/getPosixFilePermissions path NO-FOLLOW))
                   (= PRIVATE-DIR (Files/getPosixFilePermissions parent NO-FOLLOW)))
      (throw (ex-info "file must be private and broker-owned" {})))
    (with-open [in (Files/newInputStream path (into-array java.nio.file.OpenOption
                                                        [StandardOpenOption/READ LinkOption/NOFOLLOW_LINKS]))]
      (json/read-utf8 in))))

(defn read-config! [file]
  (let [text (read-private! file)
        invalid #(ex-info "invalid config" {})]
    (try
      (with-open [reader (PushbackReader. (StringReader. text))]
        (let [value (edn/read {:eof ::eof} reader)]
          (if (and (map? value) (= ::eof (edn/read {:eof ::eof} reader))) value (throw (invalid)))))
      (catch Exception _ (throw (invalid))))))

(defn executor! [factory]
  (when-not (and (symbol? factory) (namespace factory))
    (throw (ex-info "invalid executor factory" {})))
  ((requiring-resolve factory)))

(defn load! [file]
  (let [{:keys [mac-key-file token-file onepassword executor-factory browser policy] :as cfg} (read-config! file)]
    (when-not (and (map? policy)
                   (every? (fn [[[action _] {:keys [ref]}]]
                             (or (not= "call" action) (contains? (get-in onepassword [:references ref]) :key)))
                           policy))
      (throw (ex-info "invalid broker configuration" {})))
    (let [resolver (onepassword/sdk-resolver onepassword #(str/trim (read-private! token-file)))]
    (when (and executor-factory browser) (throw (ex-info "choose one executor" {})))
    (-> (dissoc cfg :onepassword :mac-key-file :token-file :executor-factory :browser)
        (assoc :mac-key (integrity/decode (str/trim (read-private! mac-key-file)))
               :vault (onepassword/vault (:references onepassword) resolver)
               :executor (cond
                           browser
                           (browser/executor (assoc browser :private-root (str (.getParent (.toAbsolutePath (Path/of ^String file (make-array String 0)))))))
                           executor-factory (executor! executor-factory)))))))
