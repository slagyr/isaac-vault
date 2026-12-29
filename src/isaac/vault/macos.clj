(ns isaac.vault.macos
  (:require [clojure.edn :as edn]
            [clojure.string :as str]
            [isaac.vault.deployment :as deployment]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.leak-scan :as scan]
            [isaac.vault.setup :as setup]
            [isaac.vault.store :as store])
  (:import (java.io PushbackReader StringReader)
           (java.lang ProcessBuilder$Redirect)
           (java.nio.file Files LinkOption OpenOption Path StandardOpenOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.util Arrays)
           (java.util.concurrent Callable Executors TimeUnit)
           (java.util.concurrent.locks LockSupport)))

(def BASE "/private/var/db/isaac-vault")
(def PLISTS "/Library/LaunchDaemons")
(def DS "/usr/bin/dscl")
(def LAUNCH "/bin/launchctl")
(def CHMOD "/bin/chmod")
(def NOFOLLOW (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn- fail! [] (throw (ex-info "macOS provisioning failed" {})))
(defn- path ^Path [^String s] (Path/of s (make-array String 0)))

(defn -command!
  ([argv] (-command! argv nil))
  ([argv input]
   (let [builder (doto (ProcessBuilder. ^java.util.List argv)
                   (.directory (java.io.File. "/"))
                   (.redirectError ProcessBuilder$Redirect/DISCARD))
         _ (.clear (.environment builder))
         process (.start builder)]
     (with-open [pool (Executors/newVirtualThreadPerTaskExecutor)]
       (try
         (let [result (.submit pool ^Callable
                               (fn []
                                 (with-open [out (.getOutputStream process)]
                                   (when input (.write out (integrity/utf8 input))))
                                 (with-open [in (.getInputStream process)]
                                   (let [b (.readNBytes in (inc (* 16 1024 1024)))]
                                     (when (> (alength b) (* 16 1024 1024)) (fail!))
                                     (String. b java.nio.charset.StandardCharsets/UTF_8)))))]
           (when-not (.waitFor process 30 TimeUnit/SECONDS) (fail!))
           (let [text (.get result 1 TimeUnit/SECONDS)]
             (when-not (zero? (.exitValue process)) (fail!))
             text))
         (finally (.destroyForcibly process)))))))

(defn root? [] (and (= "Mac OS X" (System/getProperty "os.name"))
                    (= "0" (str/trim (-command! ["/usr/bin/id" "-u"])))))

(defn terminal []
  ;; A Console alone can be forced by JVM flags; descriptors 0 and 1 must actually be terminals.
  (when-let [console (System/console)]
    (let [p (-> (ProcessBuilder. ^java.util.List ["/bin/sh" "-c" "test -t 0 && test -t 1"])
                .inheritIO .start)]
      (when (zero? (.waitFor p)) console))))

(defn- trusted-path! [s file?]
  (let [p (path s) real (.toRealPath p (make-array LinkOption 0))]
    (when-not (and (.isAbsolute p) (= p real)
                   (if file? (Files/isRegularFile p NOFOLLOW) (Files/isDirectory p NOFOLLOW))) (fail!))
    (doseq [part (take-while some? (iterate #(.getParent ^Path %) p))]
      (let [perms (PosixFilePermissions/toString (Files/getPosixFilePermissions part NOFOLLOW))
            acl (-command! ["/bin/ls" "-lde" (str part)])]
        (when-not (and (= "root" (.getName (Files/getOwner part NOFOLLOW)))
                       (not= \w (nth perms 4)) (not= \w (nth perms 7))
                       (= 1 (count (str/split-lines acl)))) (fail!))))
    p))

(defn- read-settings! [file]
  (trusted-path! file true)
  (with-open [r (PushbackReader. (StringReader. (slurp file :encoding "UTF-8")))]
    (let [s (edn/read {:eof nil} r)]
      (when-not (and (map? s) (= ::end (edn/read {:eof ::end} r))) (fail!))
      s)))

(defn- user-info [user]
  (into {} (keep (fn [line] (when-let [[_ k v] (re-matches #"([a-z]+): (.+)" line)] [k v])))
        (str/split-lines (-command! ["/usr/bin/dscacheutil" "-q" "user" "-a" "name" user]))))

(defn- plists [] (mapv #(str PLISTS "/" % ".plist") [deployment/COLLECTOR deployment/BROKER deployment/CHECKER]))

(defn- launcher [{:keys [java classpath]}]
  [java "--enable-native-access=ALL-UNNAMED" "-Dslf4j.internal.verbosity=WARN" "-cp" (str/join ":" classpath)
   "clojure.main" "-m" "isaac.vault.main"])

(defn- preflight! [{:keys [agent-user approver-user broker-user witness-user approval-origin client-port java classpath tailscale
                            onepassword browser]}]
  (trusted-path! "/private/var/db" false)
  (trusted-path! PLISTS false)
  (when-not (and (every? #(str/starts-with? % "_") [broker-user witness-user])
                 (not (str/starts-with? agent-user "_"))
                 (not-empty (get (user-info agent-user) "dir"))
                 (or (nil? approver-user) (not-empty (get (user-info approver-user) "dir")))
                 (int? client-port) (<= 1024 client-port 65535)
                 (vector? classpath) (seq classpath)
                 (not-any? #(Files/exists (path %) NOFOLLOW) (into [BASE] (plists)))
                 (every? #(empty? (user-info %)) [broker-user witness-user])) (fail!))
  (doseq [p [java tailscale (:node-path onepassword) (:script-path onepassword)]] (trusted-path! p true))
  (when browser
    (doseq [p [(:node-path browser) (:script-path browser)]] (trusted-path! p true)))
  (doseq [p classpath]
    (when (str/includes? p ":") (fail!))
    (trusted-path! p true))
  (when-not (deployment/tailnet-only? (json/read-json (-command! [tailscale "serve" "status" "--json"]))
                                     approval-origin client-port)
    (throw (ex-info "approval relay not verified" {:operator-message
                                                    "approval origin must be its own tailnet-only port"}))))

(defn- apply-mode! [file {:keys [owner mode acl flags]}]
  (-command! [CHMOD "-N" file])
  (-command! [CHMOD mode file])
  (doseq [entry acl] (-command! [CHMOD "+a" (str "user:" entry) file]))
  (when (not= owner "root") (-command! ["/usr/sbin/chown" owner file]))
  (when flags (-command! ["/usr/bin/chflags" flags file])))

(defn- secure-create! [s mode directory?]
  (let [attr (PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString mode))]
    ((if directory? #(Files/createDirectory %1 %2) #(Files/createFile %1 %2)) (path s) (into-array FileAttribute [attr]))
    (-command! [CHMOD "-N" s])))

(defn- write-new! [file content]
  (Files/writeString (path file) content
                     (into-array OpenOption [StandardOpenOption/WRITE LinkOption/NOFOLLOW_LINKS])))

(defn- discard-stage! [_]
  (let [{:keys [broker-home token]} (deployment/paths BASE)]
    (doseq [f [token broker-home BASE]] (Files/deleteIfExists (path f)))))

(defn- stage-token! [_ token]
  (let [{:keys [broker-home] token-path :token} (deployment/paths BASE)]
    (secure-create! BASE "rwx------" true)
    (try
      (secure-create! broker-home "rwx------" true)
      (secure-create! token-path "rw-------" false)
      (write-new! token-path token)
      (catch Exception e (discard-stage! nil) (throw e)))))

(defn- occupied-uids []
  (into #{} (keep #(some-> (re-find #"\s(\d+)\s*$" %) second parse-long))
        (str/split-lines (-command! [DS "." "-list" "/Users" "UniqueID"]))))

(defn- service-user! [{:keys [name home shell]} uid]
  (let [record (str "/Users/" name)]
    (-command! [DS "." "-create" record])
    (doseq [[k v] [["UserShell" shell] ["Password" "*"] ["IsHidden" "1"]
                   ["UniqueID" (str uid)] ["PrimaryGroupID" "1"] ["NFSHomeDirectory" home]]]
      (-command! [DS "." "-create" record k v]))))

(defn- await-broker! [socket]
  (let [deadline (+ (System/nanoTime) (.toNanos TimeUnit/SECONDS 30))]
    (loop []
      (when-not (Files/exists (path socket) NOFOLLOW)
        (when (>= (System/nanoTime) deadline) (fail!))
        (LockSupport/parkNanos 50000000)
        (recur)))))

(defn- install! [settings code]
  (let [{:keys [broker-home pipe config mac-key db token admin-socket]} (deployment/paths BASE)
        {:keys [users directories files] pipe-mode :pipe} (deployment/layout settings BASE)
        [broker-uid witness-uid] (take 2 (remove (occupied-uids) (range 400 500)))]
    (when-not witness-uid (fail!))
    (doseq [[user uid] (map vector users [broker-uid witness-uid])] (service-user! user uid))
    (doseq [dir (remove #{BASE broker-home} (keys directories))] (secure-create! dir "rwx------" true))
    (doseq [file (remove #{token} (keys files))] (secure-create! file "rw-------" false))
    (write-new! config (pr-str (deployment/broker-config settings BASE code (System/currentTimeMillis))))
    (write-new! mac-key (integrity/nonce))
    (with-open [_ (store/open! db)])
    (-command! ["/usr/bin/mkfifo" "-m" "600" pipe])
    (apply-mode! pipe pipe-mode)
    (doseq [[file mode] files] (apply-mode! file mode))
    (doseq [[dir mode] (reverse (vec directories))] (apply-mode! dir mode))
    (let [files (plists)]
      (doseq [[job file] (map vector (deployment/jobs settings BASE (launcher settings)) files)]
        (secure-create! file "rw-------" false)
        (write-new! file (deployment/plist job))
        (-command! ["/usr/bin/plutil" "-lint" file])
        (apply-mode! file {:owner "root" :mode "0644"}))
      (let [loaded (atom [])]
        (try
          (doseq [file files]
            (-command! [LAUNCH "bootstrap" "system" file])
            (swap! loaded conj file))
          (await-broker! admin-socket)
          (catch Exception e
            (doseq [file (reverse @loaded)]
              (try (-command! [LAUNCH "bootout" "system" file]) (catch Exception _ nil)))
            (throw e)))))))

(defn host [{:keys [stage-token!] :as ops}]
  (-> ops (dissoc :stage-token!) (assoc :write-token! stage-token!)))

(defn run-setup! [host settings!] (setup/setup! host settings!))

(defn real-setup! [file]
  (let [tty (delay (terminal))]
    (run-setup!
      (host {:root? root? :terminal? #(boolean @tty)
             :read-token! #(when-let [^chars value (.readPassword ^java.io.Console @tty "Type the 1Password service-account token: " (object-array 0))]
                             (try (String. value) (finally (Arrays/fill value (char 0)))))
             :terminal-line! #(doto (.writer ^java.io.Console @tty) (.println ^String %) .flush)
             :preflight! preflight!
             :stage-token! stage-token! :discard-staged! discard-stage!
             :reachable-token! (fn [settings token] (scan/macos-hits -command! (user-info (:agent-user settings)) token))
             :install! install!})
      #(read-settings! file))))
