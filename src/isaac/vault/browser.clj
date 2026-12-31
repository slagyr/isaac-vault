(ns isaac.vault.browser
  (:require [isaac.vault.approval :as approval]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.onepassword :as onepassword]
            [isaac.vault.request :as request])
  (:import (java.io BufferedInputStream ByteArrayInputStream ByteArrayOutputStream InputStream)
           (java.lang ProcessBuilder$Redirect ProcessHandle)
           (java.net URI)
           (java.nio.file Files LinkOption Path)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.util.concurrent Callable FutureTask TimeUnit)))

;; Leave headroom for Chromium launch (5s) plus the page wait (15s) in one exchange.
(def IO_TIMEOUT_SECONDS 30)
(def PRIVATE (PosixFilePermissions/fromString "rwx------"))
(def NO-FOLLOW (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn- fail! [] (throw (ex-info "execution failed" {})))
(defn- configured? [x] (and (string? x) (<= 1 (count x) 1024)))
(def LEGACY_SITE_KEYS #{:credentials :one-time-code :success})
(def LEGACY_SITE_MESSAGE "delete :credentials, :one-time-code and :success from :browser :sites; keep the starting :path")

(defn- absolute-path! ^Path [s]
  (let [path (Path/of ^String s (make-array String 0))]
    (when-not (.isAbsolute path) (fail!))
    path))

(defn- site-config! [{:keys [path origins] :as site}]
  (when (some #(contains? site %) LEGACY_SITE_KEYS)
    (throw (ex-info LEGACY_SITE_MESSAGE {:reason ::legacy-site-selectors})))
  (when-not (and (map? site) (every? #{:path :origins} (keys site)) (configured? path)
                 (or (nil? origins) (and (vector? origins) (<= (count origins) 8) (every? approval/https-origin? origins))))
    (fail!))
  (let [uri (URI. path)]
    (when-not (and (.startsWith ^String path "/") (not (.startsWith ^String path "//"))
                   (nil? (.getRawAuthority uri)) (not (.isAbsolute uri))) (fail!)))
  {:path path :origins (or origins [])})

(defn- read-frame! [^InputStream in limit]
  (let [buffer (ByteArrayOutputStream.)]
    (loop [left limit]
      (let [b (.read in)]
        (cond
          (= b 10) (let [reply (json/read-json (json/read-utf8 (ByteArrayInputStream. (.toByteArray buffer)) limit))]
                     (when (and (> (.size buffer) json/MAX_BODY_BYTES) (not (map? (get reply "session")))) (fail!))
                     reply)
          (or (= -1 b) (zero? left)) (fail!)
          :else (do (.write buffer b) (recur (dec left))))))))

(defn- prune! [^Path home]
  (with-open [paths (Files/walk home (make-array java.nio.file.FileVisitOption 0))]
    (doseq [path (reverse (iterator-seq (.iterator paths)))] (Files/deleteIfExists path))))

(defn- close! [{:keys [^Process process home]}]
  (try
    (.close (.getOutputStream process))
    (when-not (.waitFor process 2 TimeUnit/SECONDS)
      ;; Give Playwright's signal handler a chance to reap its browser process group.
      (.destroy process)
      (when-not (.waitFor process 2 TimeUnit/SECONDS)
        (with-open [children (.descendants process)]
          (.forEach children (fn [child] (.destroyForcibly ^ProcessHandle child))))
        (.destroyForcibly process)
        (.waitFor process 1 TimeUnit/SECONDS)))
    (finally
      (when (.isAlive process) (.destroy process))
      (.close (.getInputStream process))
      (prune! home))))

(defn- spawn! [{:keys [node-path script-path private-root]}]
  (let [home (Files/createTempDirectory ^Path private-root "browser-"
                                       (into-array FileAttribute [(PosixFilePermissions/asFileAttribute PRIVATE)]))]
    (try
      (let [builder (doto (ProcessBuilder. (into-array String [node-path script-path]))
                      (.directory (.toFile home))
                      (.redirectError ProcessBuilder$Redirect/DISCARD))
            env (.environment builder)
            _ (.clear env)
            _ (.putAll env {"HOME" (str home) "TMPDIR" (str home) "PLAYWRIGHT_BROWSERS_PATH" "0"})
            process (.start builder)]
        {:process process :in (BufferedInputStream. (.getInputStream process)) :home home})
      (catch Exception _ (prune! home) (fail!)))))

(defn- exchange! [{:keys [^Process process in]} message]
  (let [task (FutureTask. ^Callable
                         (fn []
                           (let [bytes (integrity/utf8 (str (json/write-json message) "\n"))
                                 out (.getOutputStream process)]
                             (when (> (alength bytes) (if (= "inspect-session" (:op message)) json/MAX_SESSION_BYTES json/MAX_BODY_BYTES)) (fail!))
                             (.write out bytes)
                             (.flush out)
                             (read-frame! in (if (#{"finish" "inspect-session"} (:op message)) json/MAX_SESSION_BYTES json/MAX_BODY_BYTES)))))]
    (Thread/startVirtualThread task)
    (try (.get task IO_TIMEOUT_SECONDS TimeUnit/SECONDS)
         (catch Exception _ (.cancel task true) (fail!)))))

(defn- install-config! [{:keys [node-path script-path private-root]}]
  (let [node (absolute-path! node-path) script (absolute-path! script-path) root (absolute-path! private-root)]
    (when-not (and (Files/isExecutable node) (Files/isRegularFile script NO-FOLLOW) (Files/isReadable script)
                   (Files/isDirectory root NO-FOLLOW)
                   (= PRIVATE (Files/getPosixFilePermissions root NO-FOLLOW))
                   (= (System/getProperty "user.name") (.getName (Files/getOwner root NO-FOLLOW))))
      (fail!))
    {:node-path (str node) :script-path (str script) :private-root root}))

(defn- open-context! [config request]
  (let [worker (spawn! config)]
    (try (assoc worker :origin (get (exchange! worker request) "origin"))
         (catch Exception _ (close! worker) (fail!)))))

(defn- guide! [context {:keys [op on with]} read!]
  (if (= op "fill")
    (let [prepared (exchange! context {:op "prepare" :on on :value with})]
      (if (true? (get prepared "ready"))
        (let [value (try (read! (keyword with)) (catch Exception _ nil))]
          (if (and (string? value) (not-empty value))
            (exchange! context {:op "fill" :value value})
            {"error" onepassword/READ_ANSWER}))
        prepared))
    (exchange! context (cond-> {:op op} on (assoc :on on) (some? with) (assoc :value with)))))

(defn executor
  "Use trusted, pinned Node and browser installations. launch-data is a
   broker-owned test seam, never supplied through the agent API or broker config."
  ([config] (executor config (constantly nil)))
  ([{:keys [sites] :as config} launch-data]
   (let [worker (install-config! config)
         _ (when-not (and (map? sites) (seq sites) (every? request/site? (keys sites))) (fail!))
         sites (update-vals sites site-config!)]
     {:navigate! (fn [pin {:keys [action params]}]
                   (let [site (get sites (:site params))]
                     (when-not (and (= action "login") site (approval/https-origin? pin)) (fail!))
                     (open-context! worker (merge (select-keys (launch-data) [:fixture])
                                                   {:op "navigate" :pin pin :site site}))))
      :guide! guide!
      :close! close!})))

(defn -fixture-call! [config message]
  (let [worker (spawn! (install-config! config))]
    (try (exchange! worker message) (finally (close! worker)))))
