(ns isaac.vault.api
  (:refer-clojure :exclude [agent])
  (:require [isaac.vault.approval :as approval]
            [isaac.vault.broker :as broker]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.json :as json]
            [isaac.vault.request :as request]
            [isaac.vault.session :as session]))

(def PARAMS {"site" :site "max" :max "length" :length "crew" :crew})
(def INVALID {:error "invalid request"})
(def UNAVAILABLE {:error "broker unavailable"})

(defn- parse [message]
  (try (json/read-json message) (catch Exception _ nil)))

(defn- params-map [params]
  (when (map? params)
    (into {} (map (fn [[k v]] [(get PARAMS k k) v])) params)))

(def SIGN_IN_ARGS
  {"look" #{} "click" #{"on"} "type" #{"on" "with"} "fill" #{"on" "with"} "finish" #{}})
(def VAULT_FIELDS #{"username" "password" "one-time-code"})

(defn- target? [x]
  (or (and (string? x) (<= 1 (count x) 256)) (and (integer? x) (<= 1 x 1000))))

(defn- sign-in-message [{:strs [op id on with] :as payload}]
  (when-let [args (get SIGN_IN_ARGS op)]
    (when (and (session/id? id) (= (into #{"op" "id"} args) (set (keys payload)))
               (or (not (args "on")) (target? on))
               (case op "fill" (VAULT_FIELDS with) "type" (and (string? with) (<= (count with) 4096)) true))
      (cond-> {:op op} (args "on") (assoc :on on) (args "with") (assoc :with with)))))

(defn agent [broker message]
  (try
    (let [{:strs [op id action params site method path body] :as payload} (parse message)]
      (case op
        "request" (if (= #{"op" "action" "params"} (set (keys payload)))
                    (broker/request! broker action (params-map params)) INVALID)
        "call" (if (#{#{"op" "site" "method" "path"} #{"op" "site" "method" "path" "body"}} (set (keys payload)))
                 (broker/call! broker site {:method method :path path :body body}) INVALID)
        "status" (if (and (= #{"op" "id"} (set (keys payload))) (request/id? id))
                   (broker/status broker id) INVALID)
        "session" (if (and (= #{"op" "id"} (set (keys payload))) (session/id? id))
                    (broker/collect-session! broker id) INVALID)
        (if-let [command (sign-in-message payload)] (broker/guide! broker id command) INVALID)))
    (catch Exception _ UNAVAILABLE)))

(defn- client-result [status]
  [(if (= "refused" status) 403 200) {:status status}])

(defn- challenge-result [options]
  (if options [200 (json/read-json options)] [404 {:error "not found"}]))

(defn- approve-result [broker id body raw]
  (cond
    (and (map? body) (= #{"length" "proof"} (set (keys body))) (string? (get body "length")) (map? (get body "proof")))
    (broker/approve! broker id (get body "length") (json/write-json (get body "proof")))
    (and (map? body) (not (or (contains? body "length") (contains? body "proof")))) (broker/approve! broker id raw)
    :else "refused"))

(defn client [broker method path proof]
  (try
    (let [[_ op id] (re-matches #"/(challenge|approve|deny|end)/(req-[1-9][0-9]{0,18})" path)]
      (cond
        (= ["GET" "/pending"] [method path]) [200 (broker/pending broker)]
        (= ["GET" "challenge"] [method op]) (challenge-result (broker/challenge-options broker id))
        (= ["POST" "challenge"] [method op])
        (let [body (parse proof) choice (get body "length")]
          (if-let [options (when (and (map? body) (= #{"length"} (set (keys body))) (string? choice))
                             (broker/challenge-options broker id choice))]
            (challenge-result options) (client-result "refused")))
        (= ["POST" "approve"] [method op]) (client-result (approve-result broker id (parse proof) proof))
        (= ["POST" "deny"] [method op]) (client-result (broker/deny! broker id))
        (= ["POST" "end"] [method op]) (do (broker/revoke-grant! broker id) (client-result "ended"))
        :else [404 {:error "not found"}]))
    (catch Exception _ [503 UNAVAILABLE])))

(def REGISTER_PATHS #{"/register" "/register/options"})

(defn registration [{:keys [registration-ceremony]} method path proof]
  (let [refused [403 {:status "refused"}]
        {:strs [code label] :as body} (parse proof)]
    (if-not (and (= "POST" method) registration-ceremony (map? body))
      refused
      (if (= path "/register/options")
        (if-let [options (when (#{#{"code" "label"} #{"code"}} (set (keys body)))
                           (enrollment/begin! registration-ceremony code label))]
          [200 options] refused)
        (if (and (= #{"code" "proof"} (set (keys body))) (map? (get body "proof"))
                 (= "registered" (enrollment/finish! registration-ceremony code (json/write-json (get body "proof")))))
          [200 {:status "registered"}] refused)))))

(def DEVICE_PATHS #{"/devices/options" "/devices/confirm"})

(defn devices [broker method path message]
  (let [{:strs [purpose label challenge proof] :as body} (parse message)
        fields (set (keys body))
        result (when (and (= "POST" method) (approval/label? label) (#{"add" "remove"} purpose))
                 (case path
                   "/devices/options" (when (= #{"purpose" "label"} fields)
                                        (broker/device-options! broker purpose label))
                   "/devices/confirm" (when (and (= #{"purpose" "label" "challenge" "proof"} fields)
                                                  (string? challenge) (re-matches #"[A-Za-z0-9_-]{43}" challenge)
                                                  (map? proof))
                                         (broker/confirm-device! broker purpose label challenge (json/write-json proof)))))]
    (if result [200 result] (client-result "refused"))))
