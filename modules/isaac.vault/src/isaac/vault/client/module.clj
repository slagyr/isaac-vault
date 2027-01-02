(ns isaac.vault.client.module
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [isaac.agent.approval.source :as approval]
            [isaac.foundation.cli.api :as cli]
            [isaac.foundation.config.api :as config]
            [isaac.foundation.config.root :as root]
            [isaac.foundation.nexus :as nexus])
  (:import (java.net StandardProtocolFamily URI UnixDomainSocketAddress)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.nio.channels Channels SocketChannel)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files OpenOption StandardOpenOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.time Duration)))

(def MAX_REPLY_BYTES 65536)
(def MAX_SESSION_BYTES (* 1024 1024))
(def DEFAULT_SOCKET "/private/var/db/isaac-vault/socket/agent.sock")
(def LAUNCHER "/usr/local/bin/isaac-vault")
(def TIMEOUT (Duration/ofSeconds 25))

(defn- request-id? [id]
  (and (string? id) (re-matches #"req-[1-9][0-9]{0,18}" id)))

(defn- request-path [op id]
  (when-not (request-id? id) (throw (ex-info "invalid request id" {})))
  (str "/" op "/" id))

(defn- https-origin! [value]
  (let [uri (URI. (or value ""))
        port (.getPort uri)]
    (when-not (and (= "https" (.getScheme uri)) (.getHost uri)
                   (or (= -1 port) (<= 1 port 65535))
                   (= value (str "https://" (.getHost uri) (when (pos? port) (str ":" port)))))
      (throw (ex-info "configure the exact Vault approval origin" {})))
    value))

(defn -http-call! [origin method path proof]
  (let [request (HttpRequest/newBuilder (URI. (str origin path)))
        _ (.timeout request TIMEOUT)
        _ (when (= "POST" method)
            (.header request "Content-Type" "application/json")
            (.POST request (HttpRequest$BodyPublishers/ofString (or proof ""))))]
    (with-open [client (-> (HttpClient/newBuilder) (.connectTimeout TIMEOUT) .build)]
      (let [response (.send client (.build request) (HttpResponse$BodyHandlers/ofString))]
        [(.statusCode response) (json/parse-string (.body response))]))))

(defn- approval-url [origin id]
  (str origin (request-path "approval" id)))

(defn- source-row [origin {:strs [id summary message quiet]}]
  (cond-> {:id id :summary summary :link (approval-url origin id)}
    (some? message) (assoc :message message)
    (some? quiet) (assoc :quiet quiet)))

(defn source [origin send!]
  (let [origin (https-origin! origin)]
    (reify approval/ApprovalSource
      (pending [_]
        (let [[status rows] (send! "GET" "/pending" nil)]
          (when-not (and (= 200 status) (vector? rows))
            (throw (ex-info "pending requests unavailable" {})))
          (mapv #(source-row origin %) rows)))
      (approve [_ id proof]
        (let [[status body] (send! "POST" (request-path "approve" id) proof)]
          (if (and (= 200 status) (= "approved" (get body "status"))) :approved :refused)))
      (deny [_ id]
        (let [[status body] (send! "POST" (request-path "deny" id) nil)]
          (when-not (and (= 200 status) (= "denied" (get body "status")))
            (throw (ex-info "denial refused" {}))))))))

(defn- approval-origin! []
  (https-origin! (config/resolved-slice [:vault :approval-origin] {:root (root/current-root) :fs (nexus/get :fs)})))

(defn approval-source []
  (let [origin (approval-origin!)]
    (source origin (partial -http-call! origin))))

(defn socket-call! [^String path request]
  (with-open [socket (SocketChannel/open StandardProtocolFamily/UNIX)]
    (.connect socket (UnixDomainSocketAddress/of path))
    (.write (Channels/newOutputStream socket) (.getBytes (str (json/generate-string request) "\n") StandardCharsets/UTF_8))
    (let [handover? (#{"finish" "session"} (:op request))
          limit (if handover? MAX_SESSION_BYTES MAX_REPLY_BYTES)
          data (.readNBytes (Channels/newInputStream socket) (inc limit))]
      (when (> (alength data) limit) (throw (ex-info "invalid broker reply" {})))
      (let [reply (json/parse-string (String. data StandardCharsets/UTF_8))]
        (when (and (> (alength data) MAX_REPLY_BYTES) (not (and handover? (map? (get reply "session")))))
          (throw (ex-info "invalid broker reply" {})))
        reply))))

(defn- approval-link [{:strs [id status]}]
  (when (and (= "pending" status) (request-id? id))
    (try (approval-url (approval-origin!) id)
         (catch Exception _ nil))))

(defn- tool-call [socket-path message]
  (try
    (let [op (:op message)
          fields (cond-> ["id" "status" "result" "error"]
                   (= "call" op) (into ["code" "content-type" "body" "truncated"]))
          reply (select-keys (socket-call! socket-path message) fields)
          link (when (#{"request" "call"} op) (approval-link reply))]
      (json/generate-string (cond-> reply link (assoc "approve" link))))
    (catch Exception _
      (if (= "call" (:op message))
        (json/generate-string {:error "Vault reply unavailable; call may have gone through"})
        "Vault broker unavailable"))))

(def HOST_ARGS ["session_key" "caller_crew" "turn_cwd" "request_id" "progress!" "crew" "state_dir"])

(defn- with-tool-args [handler & [with-crew?]]
  (fn [args]
    ;; Check for collisions before dropping host metadata or operation-specific unused fields.
    (let [normalized (reduce-kv (fn [result key value]
                                  ;; Keep keyword namespaces so unknown names stay unknown.
                                  (let [field (if (keyword? key) (subs (str key) 1) key)]
                                    (if (contains? result field)
                                      (reduced nil)
                                      (assoc result field value))))
                                {} args)]
      (if normalized
        (let [args (apply dissoc normalized HOST_ARGS)
              crew (get normalized "caller_crew")]
          (if with-crew? (handler args crew) (handler args)))
        "Duplicate Vault argument"))))

(defn status-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:description "Read the broker status of a Vault request; cannot approve or run it."
   :parameters {:type "object" :properties {"id" {:type "string"}} :required ["id"] :additionalProperties false}
   :handler (with-tool-args
              (fn [{:strs [id] :as args}]
                (cond
                  (some #(not= "id" %) (keys args)) "Invalid Vault status request"
                  (request-id? id) (tool-call socket-path {:op "status" :id id})
                  :else "Invalid Vault request ID")))})

(defn- empty-arg? [value]
  (or (nil? value) (and (string? value) (str/blank? value))))

(defn- missing-arg [args required]
  (some #(when (empty-arg? (get args %)) %) required))

(def LENGTHS ["once" "1 day" "30 days" "1 year" "until ended"])

(defn- request-message [{:strs [action site max length] :as args} crew]
  (let [login?   (= "login" action)
        required (cond-> ["action" "site"] (= "checkout" action) (conj "max"))
        missing  (missing-arg args required)
        args     (cond-> args (or login? (and (= "call" action) (empty-arg? max))) (dissoc "max"))]
    (cond
      missing {:error (str "Vault request requires " missing)}
      (and (= (set required) (set (keys (dissoc args "length"))))
           (or (not (contains? args "length")) (some #{length} LENGTHS))
           (string? site) (re-matches #"[a-z0-9][a-z0-9-]{0,63}" site)
           (or (#{"call" "login"} action) (and (= "checkout" action) (pos-int? max))))
      {:op "request" :action action
       :params (cond-> {:site site}
                 (= "checkout" action) (assoc :max max)
                 length (assoc :length length)
                 (or (keyword? crew) (and (string? crew) (not (str/blank? crew))))
                 (assoc :crew (name crew)))})))

(defn request-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:context [:caller-crew]
   :description "Request Vault approval to log in, make API calls, or check out on a configured site. Checkout requires max in whole dollars. Omit length to ask for the site maximum."
   :parameters {:type "object" :properties {"action" {:type "string" :enum ["login" "call" "checkout"]}
                                            "site" {:type "string"}
                                            "length" {:type "string" :enum LENGTHS}
                                            "max" {:type "integer" :minimum 1
                                                   :description "Only for checkout; omit for login."}}
                :required ["action" "site"] :additionalProperties false}
   :handler (with-tool-args
              (fn [args crew]
                (if-let [{:keys [error] :as message} (request-message args crew)]
                  (or error (tool-call socket-path message))
                  "Invalid Vault request")) true)})

(def CALL_REQUIRED ["site" "method" "path"])
(def CALL_FIELDS (conj (set CALL_REQUIRED) "body"))

(defn- call-message [{:strs [site method path body] :as args}]
  (let [extra (first (remove CALL_FIELDS (keys args)))
        invalid (some #(when-not (string? (get args %)) %) CALL_REQUIRED)]
    (cond
      extra {:error (if (and (string? extra) (re-matches #"[A-Za-z_][A-Za-z_0-9-]{0,63}" extra))
                      (str "Vault call does not use " extra) "Invalid Vault call argument name")}
      (missing-arg args CALL_REQUIRED) {:error (str "Vault call requires " (missing-arg args CALL_REQUIRED))}
      invalid {:error (str "Invalid Vault " invalid)}
      (not (or (nil? body) (string? body) (map? body) (vector? body))) {:error "Invalid Vault body"}
      :else (cond-> {:op "call" :site site :method method :path path}
              (not (empty-arg? body)) (assoc :body body)))))

(defn call-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:description (str "Make an HTTPS API call to a configured site. Use an uppercase method and a path starting with /. "
                     "The vault adds the credential. If pending, pass the approve link to your person and call again "
                     "after approval. If told the call may have gone through, check before calling again.")
   :timeout-ms 35000
   :parameters {:type "object" :required CALL_REQUIRED :additionalProperties false
                :properties {"site" {:type "string"} "method" {:type "string"} "path" {:type "string"}
                             "body" {:anyOf [{:type "string"} {:type "object"} {:type "array"} {:type "null"}]
                                     :description "Optional JSON text, object or array. Omit for no body."}}}
   :handler (with-tool-args
              (fn [args]
                (let [{:keys [error] :as message} (call-message args)]
                  (or error (tool-call socket-path message)))))})

(defn- write-session! [state]
  (let [permissions (PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString "rw-------"))
        path (Files/createTempFile "vault-session-" ".json" (into-array FileAttribute [permissions]))]
    (try
      (Files/writeString path (json/generate-string state)
                         (into-array OpenOption [StandardOpenOption/WRITE StandardOpenOption/TRUNCATE_EXISTING
                                                 java.nio.file.LinkOption/NOFOLLOW_LINKS]))
      (str (.toAbsolutePath path))
      (catch Exception e (Files/deleteIfExists path) (throw e)))))

(def SIGN_IN_ARGS {"look" #{} "click" #{"on"} "type" #{"on" "with"} "fill" #{"on" "with"} "finish" #{}})
(def SAFE_ERRORS #{"unknown session" "not signed in" "not the approved site" "not a password field"
                   "ambiguous target" "target not found" "look again for numbers" "field unavailable"
                   "unsafe form destination" "password fill limit reached" "vault field unavailable"
                   "the vault could not read that value; try again"
                   "sign-in response too large" "session contains a vault value" "page changed; look again"
                   "invalid request" "sign-in unavailable"})

(defn- sign-in-message [{:strs [op id on with] :as args}]
  (let [fields   (get SIGN_IN_ARGS op)
        required (into ["id" "op"] (filter (or fields #{}) ["on" "with"]))
        missing  (missing-arg args required)]
    (cond
      missing {:error (str "Vault sign-in requires " missing)}
      fields (let [unused   (remove fields ["on" "with"])
                   supplied (some #(when-not (empty-arg? (get args %)) %) unused)]
               (cond
                 supplied {:error (str "Vault sign-in does not use " supplied)}
                 (and (string? id) (re-matches #"s-[A-Za-z0-9_-]{1,64}" id)
                      (= (set required) (set (keys (apply dissoc args unused)))))
                 (cond-> {:id id :op op} (fields "on") (assoc :on on) (fields "with") (assoc :with with)))))))

(defn- blocked-origin? [value]
  (try (and (string? value) (https-origin! value))
       (catch Exception _ false)))

(defn- egress-notices [{:strs [blocked blockedDestinationRedacted]}]
  (let [origins (when (vector? blocked) (filterv blocked-origin? blocked))]
    (cond-> {}
      (seq origins) (assoc "blocked" origins)
      (true? blockedDestinationRedacted) (assoc "blockedDestinationRedacted" true))))

(defn- sign-in-call [socket-path {:keys [op] :as message}]
  (try
    (let [{:strs [session address error] :as reply} (socket-call! socket-path message)
          notices (egress-notices reply)]
      (cond
        (and (= "finish" op) (string? address) (= #{"cookies" "origins"} (set (keys session)))
             (every? vector? (vals session)))
        (json/generate-string (merge {:status "session collected" :address address :path (write-session! session)} notices))

        (SAFE_ERRORS error) (json/generate-string (merge (select-keys reply ["error" "choices"]) notices))
        (and (= "look" op) (map? (get reply "page"))) (json/generate-string (merge (select-keys reply ["page"]) notices))
        (and (#{"click" "type" "fill"} op) (true? (get reply "ok"))) (json/generate-string (merge {:ok true} notices))
        :else "Vault sign-in unavailable"))
    (catch Exception _ "Vault sign-in unavailable")))

(defn session-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:description (str "Guide an approved Vault sign-in. Request login and wait for approval; copy the s- handle from status. "
                     "Use look to read the address, text and numbered controls. Use click with on, or type ordinary text "
                     "with on and with. Use fill with on and with=username, password or one-time-code; the vault reads "
                     "and types it without showing it to you. Target a visible label or a number from the latest look. "
                     "Look again after each page change. A blocked reply lists HTTPS origins stopped for carrying a vault value; "
                     "tell your person and let them decide whether to list the destination. "
                     "When signed in, call finish and load the returned private file "
                     "as Playwright storageState in a new browser, then open the returned address. Do not read or share "
                     "the file; delete it once loaded. The sign-in expires five minutes after approval.")
   :parameters {:type "object" :required ["id" "op"] :additionalProperties false
                :properties {"id" {:type "string"} "op" {:type "string" :enum ["look" "click" "type" "fill" "finish"]}
                             "on" {:anyOf [{:type "string"} {:type "integer" :minimum 1}]
                                   :description "Only for click, type and fill; otherwise omit."}
                             "with" {:type "string" :description "Only for type and fill; otherwise omit."}}}
   :handler (with-tool-args
              (fn [args]
                (if-let [{:keys [error] :as message} (sign-in-message args)]
                  (or error (sign-in-call socket-path message))
                  "Invalid Vault sign-in command")))})

(defn launch! [id]
  (let [builder (doto (ProcessBuilder. ^java.util.List [LAUNCHER "approve" id]) .inheritIO)]
    ;; Only the separately installed, trusted executable handles the passphrase.
    (.clear (.environment builder))
    (.waitFor (.start builder))))

(defmethod cli/run :vault [_ {:keys [_raw-args]}]
  (let [[action id] _raw-args]
    (if (and (= 2 (count _raw-args)) (= "approve" action) (request-id? id))
      (try (launch! id)
           (catch Exception _
             (binding [*out* *err*] (println "Could not run the installed isaac-vault command")) 1))
      (do (binding [*out* *err*] (println "Usage: isaac vault approve ID")) 1))))
