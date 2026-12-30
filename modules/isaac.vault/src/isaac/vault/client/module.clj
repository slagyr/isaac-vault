(ns isaac.vault.client.module
  (:require [cheshire.core :as json]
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

(defn source [send!]
  (reify approval/ApprovalSource
    (pending [_]
      (let [[status rows] (send! "GET" "/pending" nil)]
        (when-not (and (= 200 status) (vector? rows))
          (throw (ex-info "pending requests unavailable" {})))
        (mapv (fn [row] {:id (get row "id") :summary (get row "summary")}) rows)))
    (approve [_ id proof]
      (let [[status body] (send! "POST" (request-path "approve" id) proof)]
        (if (and (= 200 status) (= "approved" (get body "status"))) :approved :refused)))
    (deny [_ id]
      (let [[status body] (send! "POST" (request-path "deny" id) nil)]
        (when-not (and (= 200 status) (= "denied" (get body "status")))
          (throw (ex-info "denial refused" {})))))))

(defn- approval-origin! []
  (https-origin! (config/resolved-slice [:vault :approval-origin] {:root (root/current-root) :fs (nexus/get :fs)})))

(defn approval-source [] (source (partial -http-call! (approval-origin!))))

(defn socket-call! [^String path request]
  (with-open [socket (SocketChannel/open StandardProtocolFamily/UNIX)]
    (.connect socket (UnixDomainSocketAddress/of path))
    (.write (Channels/newOutputStream socket) (.getBytes (str (json/generate-string request) "\n") StandardCharsets/UTF_8))
    (let [data (.readNBytes (Channels/newInputStream socket) (inc MAX_REPLY_BYTES))]
      (when (> (alength data) MAX_REPLY_BYTES) (throw (ex-info "invalid broker reply" {})))
      (json/parse-string (String. data StandardCharsets/UTF_8)))))

(defn- approval-link [{:strs [id status]}]
  (when (and (= "pending" status) (request-id? id))
    (try (str (approval-origin!) (request-path "approval" id))
         (catch Exception _ nil))))

(defn- tool-call [socket-path message]
  (try
    (let [reply (select-keys (socket-call! socket-path message) ["id" "status" "result" "error"])
          link (when (= "request" (:op message)) (approval-link reply))]
      (json/generate-string (cond-> reply link (assoc "approve" link))))
    (catch Exception _ "Vault broker unavailable")))

(defn status-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:description "Read the broker status of a Vault request; cannot approve or run it."
   :parameters {:type "object" :properties {"id" {:type "string"}} :required ["id"] :additionalProperties false}
   :handler (fn [{:strs [id]}]
              (if (request-id? id) (tool-call socket-path {:op "status" :id id}) "Invalid Vault request ID"))})

(defn- request-message [{:strs [action site max] :as args}]
  (when (and (string? site) (re-matches #"[a-z0-9][a-z0-9-]{0,63}" site))
    (case action
      "login" (when (= #{"action" "site"} (set (keys args)))
                {:op "request" :action action :params {:site site}})
      "checkout" (when (and (= #{"action" "site" "max"} (set (keys args))) (pos-int? max))
                   {:op "request" :action action :params {:site site :max max}})
      nil)))

(defn request-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:description "Request a Vault login or checkout on a configured site. Checkout requires max in whole dollars."
   :parameters {:type "object" :properties {"action" {:type "string" :enum ["login" "checkout"]}
                                            "site" {:type "string"}
                                            "max" {:type "integer" :minimum 1}}
                :required ["action" "site"] :additionalProperties false}
   :handler (fn [args]
              ;; Strip only Isaac's reserved metadata before checking the exact request shape.
              (let [args (dissoc args "session_key" "caller_crew" "turn_cwd" "request_id" "progress!" "crew" "state_dir"
                                     :session_key :caller_crew :turn_cwd :request_id :progress! :crew :state_dir)]
                (if-let [message (request-message args)] (tool-call socket-path message) "Invalid Vault request")))})

(defn- write-session! [state]
  (let [permissions (PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString "rw-------"))
        path (Files/createTempFile "vault-session-" ".json" (into-array FileAttribute [permissions]))]
    (try
      (Files/writeString path (json/generate-string state)
                         (into-array OpenOption [StandardOpenOption/WRITE StandardOpenOption/TRUNCATE_EXISTING
                                                 java.nio.file.LinkOption/NOFOLLOW_LINKS]))
      (str (.toAbsolutePath path))
      (catch Exception e (Files/deleteIfExists path) (throw e)))))

(defn- collect-session [socket-path id]
  (try
    (let [reply (socket-call! socket-path {:op "session" :id id})
          state (get reply "session")]
      (if (and (= #{"cookies" "origins"} (set (keys state))) (every? vector? (vals state)))
        (json/generate-string {:status "session collected" :path (write-session! state)})
        "Vault session unavailable"))
    (catch Exception _ "Vault session unavailable")))

(defn session-tool [{:keys [socket-path] :or {socket-path DEFAULT_SOCKET}}]
  {:description "Collect a Vault login session once. Load the returned private file as browser storage state; do not read or share its contents."
   :parameters {:type "object" :properties {"id" {:type "string"}} :required ["id"] :additionalProperties false}
   :handler (fn [{:strs [id]}]
              (if (and (string? id) (re-matches #"s-[A-Za-z0-9_-]{1,64}" id))
                (collect-session socket-path id)
                "Invalid Vault session ID"))})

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
