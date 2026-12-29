(ns isaac.vault.browser
  (:require [c3kit.apron.schema :as schema]
            [isaac.vault.approval :as approval]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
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
(def SELECTOR {:type :string :validate configured?})
(def SITE
  {:path SELECTOR :success SELECTOR
   :credentials {:type :map :schema {:username SELECTOR :password SELECTOR :submit SELECTOR}}
   :one-time-code {:type :map :schema {:code SELECTOR :submit SELECTOR}}})

(defn- absolute-path! ^Path [s]
  (let [path (Path/of ^String s (make-array String 0))]
    (when-not (.isAbsolute path) (fail!))
    path))

(defn- site-config! [site]
  (let [{:keys [path success credentials one-time-code]} (schema/validate! SITE site)
        uri (URI. path)]
    (when-not (and (.startsWith ^String path "/") (nil? (.getRawAuthority uri))
                   (not (.isAbsolute uri)) (not (.startsWith ^String path "//"))
                   (every? configured? (concat [success] ((juxt :username :password :submit) credentials)))
                   (or (nil? one-time-code) (every? configured? ((juxt :code :submit) one-time-code))))
      (fail!))
    (cond-> {:path path :success success
             :credentials {:fields (select-keys credentials [:username :password]) :submit (:submit credentials)}}
      one-time-code (assoc :one-time-code {:fields {:one-time-code (:code one-time-code)}
                                          :submit (:submit one-time-code)}))))

(defn- read-frame! [^InputStream in]
  (let [buffer (ByteArrayOutputStream.)]
    (loop [left json/MAX_BODY_BYTES]
      (let [b (.read in)]
        (cond
          (= b 10) (json/read-json (json/read-utf8 (ByteArrayInputStream. (.toByteArray buffer))))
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
                             (when (> (alength bytes) json/MAX_BODY_BYTES) (fail!))
                             (.write out bytes)
                             (.flush out)
                             (read-frame! in))))]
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

(defn- fill-stage! [context field-reader expected]
  (let [fields (get (exchange! context {:op "prepare"}) "fields")
        expected-names (into #{} (map name) expected)]
    (when-not (and (vector? fields) (= (count expected) (count fields)) (= expected-names (set fields))) (fail!))
    (let [values (field-reader expected)]
      (when-not (= expected (set (keys values))) (fail!))
      (when-not (true? (get (exchange! context {:op "fill" :values values}) "ok")) (fail!)))))

(defn executor
  "Use trusted, pinned Node and browser installations. launch-data is an optional fixture seam
   for local tests, never configured through the agent API or broker EDN file."
  ([config] (executor config (constantly nil)))
  ([{:keys [sites] :as config} launch-data]
   (let [worker (install-config! config)
         sites (try
                 (when-not (and (map? sites) (seq sites) (every? request/site? (keys sites))) (fail!))
                 (update-vals sites site-config!)
                 (catch Exception _ (throw (ex-info "invalid browser site configuration" {}))))
         site-for #(get sites (get-in % [:params :site]))]
     {:staged? true
      :navigate! (fn [pin {:keys [action] :as job}]
                   (let [site (site-for job)]
                     (when-not (and (= action "login") site (approval/https-origin? pin)) (fail!))
                     (open-context! worker (merge (select-keys (launch-data) [:fixture])
                                                   {:op "navigate" :pin pin :site site}))))
      :perform! (fn [context {:keys [pin] :as job} field-reader]
                  (when-not (= pin (:origin context)) (fail!))
                  (fill-stage! context field-reader #{:username :password})
                  (when (:one-time-code (site-for job)) (fill-stage! context field-reader #{:one-time-code})))
      :session! #(get (exchange! % {:op "session"}) "session")
      :close! close!})))

(defn -fixture-call! [config message]
  (let [worker (spawn! (install-config! config))]
    (try (exchange! worker message) (finally (close! worker)))))
