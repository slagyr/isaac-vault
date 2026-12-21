(ns isaac.vault.admin)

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
