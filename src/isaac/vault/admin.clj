(ns isaac.vault.admin
  (:require [isaac.vault.integrity :as integrity]))

(defn key-id? [id]
  (and (string? id) (boolean (re-matches #"[a-zA-Z0-9_-]{1,2048}" id))))

(defn revoke-key! [{:keys [root? terminal? revoke!]} id]
  (try
    (cond
      (not (and (root?) (terminal?))) {:exit 1 :lines ["revoke-key requires a root terminal"]}
      (not (key-id? id)) {:exit 1 :lines ["invalid key id"]}
      (revoke! id) {:exit 0 :lines []}
      :else {:exit 1 :lines ["no active key matched"]})
    (catch Exception _ {:exit 1 :lines ["key revocation failed"]})))

(defn add-key! [{:keys [root? terminal? issue-code! terminal-line!]}]
  (try
    (if-not (and (root?) (terminal?))
      {:exit 1 :lines ["add-key requires a root terminal"]}
      (let [code (integrity/nonce)
            result (issue-code! (integrity/hash-edn code))
            status (if (map? result) (get result "status") result)
            active (when (map? result) (get result "active"))]
        (case status
          "full" {:exit 1 :lines [(str (if (and (integer? active) (> active 2)) active "two")
                                      " keys are registered; revoke one first")]}
          "issued" (do (terminal-line! (str "One-time passkey registration code: " code))
                       {:exit 0 :lines []})
          {:exit 1 :lines ["backup key enrollment unavailable"]})))
    (catch Exception _ {:exit 1 :lines ["backup key enrollment failed"]})))
