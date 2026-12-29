(ns isaac.vault.setup
  (:require [clojure.string :as str]
            [isaac.vault.approval :as approval]
            [isaac.vault.integrity :as integrity])
  (:import (java.net URI)))

(defn account? [s] (and (string? s) (boolean (re-matches #"[a-z_][a-z0-9_-]{0,30}" s))))

(defn- port [origin]
  (let [n (.getPort (URI. origin))] (if (= -1 n) 443 n)))

(defn approval-port? [approval funnel]
  (and (approval/https-origin? approval) (approval/https-origin? funnel)
       (not= 443 (port approval)) (not= (port approval) (port funnel))))

(defn- failure [& lines] {:exit 1 :lines (vec lines)})

(defn- handoff! [{:keys [read-token! write-token! reachable-token! install! terminal-line! discard-staged!]} settings]
  (let [token (read-token!)]
    (if-not (and (string? token) (<= 1 (count token) 4096) (re-matches #"[!-~]+" token))
      (failure "no valid token entered")
      (do
        (write-token! settings token)
        (if-let [places (try (seq (reachable-token! settings token))
                             (catch Exception e
                               (when discard-staged! (discard-staged! settings))
                               (throw e)))]
          (do
            (when discard-staged! (discard-staged! settings))
            {:exit 1 :lines (mapv (fn [place]
                                   (str "token still reachable by " (:agent-user settings) ": "
                                        (str/replace place token "[redacted]"))) places)})
          (let [code (integrity/nonce)]
            (install! settings code)
            (terminal-line! (str "One-time passkey registration code: " code))
            {:exit 0 :lines []}))))))

(defn setup! [{:keys [root? terminal? preflight!] :as host} settings!]
  (try
    (cond
      (not (root?)) (failure "setup must run with sudo")
      (not (terminal?)) (failure "token must be typed at a terminal")
      :else
      (let [{:keys [agent-user approver-user broker-user witness-user approval-origin funnel-origin] :as settings} (settings!)]
        (cond
          (not (approval-port? approval-origin funnel-origin))
          (failure "approval origin must be its own tailnet-only port")
          (not (and (every? account? [agent-user broker-user witness-user])
                    (= 3 (count (set [agent-user broker-user witness-user])))
                    (not-any? #{"root"} [agent-user broker-user witness-user])))
          (failure "setup requires three distinct non-root accounts")
          (and (some? approver-user)
               (not (and (account? approver-user)
                         (not (contains? #{"root" agent-user broker-user witness-user} approver-user)))))
          (failure "terminal approver must be a distinct local account")
          :else (do (preflight! settings) (handoff! host settings)))))
    (catch Exception e
      (failure (case (:operator-message (ex-data e))
                 "approval origin must be its own tailnet-only port" "approval origin must be its own tailnet-only port"
                 "vault setup failed; check the installation configuration and permissions")))))
