(ns isaac.vault.store
  (:require [clojure.edn :as edn]
            [isaac.vault.integrity :as integrity])
  (:import (java.sql Connection DriverManager PreparedStatement)
           (java.time Instant)
           (java.time.format DateTimeParseException)
           (org.sqlite SQLiteConfig)))

(defn- prepare ^PreparedStatement [^Connection conn [sql & args]]
  (let [stmt (.prepareStatement conn sql)]
    (try
      (doseq [[i value] (map-indexed vector args)] (.setObject stmt (inc i) value))
      stmt
      (catch Exception e (.close stmt) (throw e)))))

(defn execute! [conn statement]
  (with-open [stmt (prepare conn statement)] (.executeUpdate stmt)))

(defn query [conn statement]
  (with-open [stmt (prepare conn statement)
              rs (.executeQuery stmt)]
    (let [md (.getMetaData rs)
          columns (mapv #(keyword (.getColumnLabel md %)) (range 1 (inc (.getColumnCount md))))]
      (loop [rows (transient [])]
        (if (.next rs)
          (recur (conj! rows (zipmap columns (map-indexed (fn [i _] (.getObject rs (inc i))) columns))))
          (persistent! rows))))))

(defn open-audit! ^Connection [path]
  (let [config (doto (SQLiteConfig.) (.setReadOnly true))]
    (.createConnection config (str "jdbc:sqlite:" path))))

(def ^:dynamic *audit-clock* #(Instant/now))

(defn transaction!
  ([conn f] (transaction! conn nil f))
  ([conn witness! f] (transaction! conn witness! *audit-clock* f))
  ([conn witness! clock f]
   (locking conn
     (execute! conn ["BEGIN IMMEDIATE"])
     (let [[result checkpoints]
           (try
             (let [prior (when witness! (:seq (first (query conn ["SELECT MAX(seq) AS seq FROM audit"]))))
                   result (binding [*audit-clock* clock] (f conn))
                   checkpoints (when witness!
                                 (query conn ["SELECT seq, digest FROM audit WHERE seq > ? ORDER BY seq" (or prior 0)]))]
               (execute! conn ["COMMIT"])
               [result checkpoints])
             (catch Throwable e
               (try (execute! conn ["ROLLBACK"]) (catch Exception rollback (.addSuppressed e rollback)))
               (throw e)))]
       ;; A committed authorization must never be retried because publication failed.
       (doseq [checkpoint checkpoints]
         (try (witness! checkpoint)
              (catch Exception _ (.println System/err "{\"event\":\"audit/publication-failed\"}"))))
       result))))

(defn- create-approvers! [conn]
  (execute! conn [(str "CREATE TABLE IF NOT EXISTS approver (id TEXT PRIMARY KEY NOT NULL, "
                       "label TEXT NOT NULL, handle TEXT NOT NULL, cose TEXT NOT NULL, "
                       "revoked INTEGER NOT NULL DEFAULT 0)")]))

(defn- migrate-approvers! [conn]
  (when (some #(= "slot" (:name %)) (query conn ["PRAGMA table_info(approver)"]))
    (execute! conn ["ALTER TABLE approver RENAME TO approver_legacy"])
    (create-approvers! conn)
    (execute! conn [(str "INSERT INTO approver (id,label,handle,cose,revoked) "
                         "SELECT id,label,handle,cose,revoked FROM approver_legacy")])
    (execute! conn ["DROP TABLE approver_legacy"]))
  (create-approvers! conn))

(defn audit-time ^Instant [value]
  (when (string? value)
    (try (Instant/parse value) (catch DateTimeParseException _ nil))))

(defn- index-audit-time! [conn seq ^Instant time]
  (execute! conn ["INSERT INTO audit_times (time_ms, seq) VALUES (?, ?)" (.toEpochMilli time) seq]))

(defn- migrate-audit-times! [conn]
  ;; Only streamed calls had timestamps before the index existed. Backfill the index
  ;; once without updating the audit table, including its witnessed bodies/digests.
  (when (empty? (query conn ["SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_times'"]))
    (execute! conn [(str "CREATE TABLE audit_times (time_ms INTEGER NOT NULL, seq INTEGER NOT NULL, "
                         "PRIMARY KEY (time_ms, seq)) WITHOUT ROWID")])
    (doseq [{:keys [seq body]} (query conn ["SELECT seq, body FROM audit WHERE instr(body, ':time ') > 0"])
            :let [time (try (audit-time (:time (edn/read-string body))) (catch Exception _ nil))]
            :when time]
      (index-audit-time! conn seq time))))

(defn open! ^Connection [path]
  (let [conn (DriverManager/getConnection (str "jdbc:sqlite:" path))]
    (try
      (query conn ["PRAGMA busy_timeout = 5000"])
      (doseq [sql ["CREATE TABLE IF NOT EXISTS ids (seq INTEGER PRIMARY KEY AUTOINCREMENT)"
                   "CREATE TABLE IF NOT EXISTS counters (credential TEXT PRIMARY KEY, count INTEGER NOT NULL, tag TEXT)"
                   (str "CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, action TEXT NOT NULL, "
                        "site TEXT NOT NULL, state TEXT NOT NULL, body TEXT, tag TEXT)")
                   "CREATE INDEX IF NOT EXISTS grants_by_action ON grants(action,site,state)"
                   "CREATE TABLE IF NOT EXISTS key_approval_times (id TEXT PRIMARY KEY, approved_at INTEGER NOT NULL)"
                   "CREATE TABLE IF NOT EXISTS grant_uses (id TEXT PRIMARY KEY, day INTEGER NOT NULL, uses INTEGER NOT NULL)"
                   "CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL)"
                   (str "CREATE TABLE IF NOT EXISTS terminal_attempts (slot INTEGER PRIMARY KEY CHECK (slot = 1), "
                        "strikes INTEGER NOT NULL, locked_until INTEGER)")]]
        (execute! conn [sql]))
      (transaction! conn (fn [tx]
                           (migrate-approvers! tx)
                           (when-not (some #(= "added_at" (:name %)) (query tx ["PRAGMA table_info(approver)"]))
                             (execute! tx ["ALTER TABLE approver ADD COLUMN added_at INTEGER"]))
                           (migrate-audit-times! tx)))
      conn
      (catch Exception e (.close conn) (throw e)))))

(defn- utc-day [millis] (Math/floorDiv (long millis) 86400000))

(defn record-grant-use! [tx id now]
  (execute! tx [(str "INSERT INTO grant_uses (id,day,uses) VALUES (?,?,1) ON CONFLICT(id) DO UPDATE "
                     "SET uses = CASE WHEN day = excluded.day THEN uses + 1 ELSE 1 END, day = excluded.day")
                id (utc-day now)]))

(defn grant-uses-today [tx now]
  (into {} (map (juxt :id :uses)) (query tx ["SELECT id, uses FROM grant_uses WHERE day = ?" (utc-day now)])))

(defn terminal-attempts [conn]
  (locking conn
    (first (query conn ["SELECT strikes, locked_until AS 'locked-until' FROM terminal_attempts WHERE slot = 1"]))))

(defn save-terminal-attempts! [tx strikes locked-until]
  (execute! tx ["INSERT OR REPLACE INTO terminal_attempts (slot, strikes, locked_until) VALUES (1, ?, ?)"
                strikes locked-until]))

(defn clear-terminal-attempts! [tx]
  (execute! tx ["DELETE FROM terminal_attempts WHERE slot = 1"]))

(defn next-id! [conn]
  (execute! conn ["INSERT INTO ids DEFAULT VALUES"])
  (let [n (:seq (first (query conn ["SELECT last_insert_rowid() AS seq"])))]
    (execute! conn ["DELETE FROM ids WHERE seq = ?" n])
    (str "req-" n)))

(defn audit-head [conn]
  (locking conn
    (first (query conn ["SELECT seq, digest FROM audit ORDER BY seq DESC LIMIT 1"]))))

(defn audit! [conn event]
  (let [{:keys [seq digest]} (audit-head conn)
        n (inc (or seq 0))
        time (*audit-clock*)
        body (integrity/encode-edn (into (sorted-map) (assoc event :time (str time))))
        next-digest (integrity/hash-edn ["audit/v1" n digest body])]
    (execute! conn ["INSERT INTO audit (seq, body, digest) VALUES (?, ?, ?)" n body next-digest])
    (index-audit-time! conn n time)
    {:seq n :digest next-digest}))

(defn audit-events [conn]
  (locking conn
    (mapv (comp edn/read-string :body) (query conn ["SELECT body FROM audit ORDER BY seq"]))))

(defn audit-window
  "Reducible snapshot of the indexed time window [start, end), newest first.
   Read short batches so grouping and decoding never hold the writer's lock."
  [conn start end]
  (let [max-seq (locking conn (or (:seq (audit-head conn)) 0))
        batch-size 128]
    (reify clojure.lang.IReduceInit
      (reduce [_ rf initial]
        (loop [cursor [end 0] acc initial]
          (let [page (locking conn
                       (query conn (into [(str "SELECT t.time_ms, t.seq, a.body FROM audit_times t "
                                               "CROSS JOIN audit a ON a.seq = t.seq "
                                               "WHERE t.time_ms >= ? AND (t.time_ms, t.seq) < (?, ?) AND t.seq <= ? "
                                               "ORDER BY t.time_ms DESC, t.seq DESC LIMIT ?") start]
                                         (concat cursor [max-seq batch-size]))))
                result (reduce (fn [acc {:keys [body]}] (let [next (rf acc (edn/read-string body))]
                                                         (if (reduced? next) (reduced next) next)))
                               acc page)]
            (cond
              (reduced? result) @result
              (< (count page) batch-size) result
              :else (recur ((juxt :time_ms :seq) (peek page)) result))))))))

(defn verify-audit
  "Verify the local chain and, if supplied, a previously witnessed head from outside this database."
  [conn checkpoint]
  (locking conn
    (loop [expected 1 prior nil [row & more] (query conn ["SELECT seq, body, digest FROM audit ORDER BY seq"])]
      (if (nil? row)
        (if (and checkpoint (<= expected (:seq checkpoint))) {:ok false :entry expected} {:ok true})
        (let [{:keys [seq body digest]} row]
          (if (or (not= expected seq)
                  (not= digest (integrity/hash-edn ["audit/v1" seq prior body]))
                  (and (= seq (:seq checkpoint)) (not= digest (:digest checkpoint))))
            {:ok false :entry expected}
            (recur (inc expected) digest more)))))))

(defn enrolled? [conn]
  (locking conn (boolean (seq (query conn ["SELECT 1 FROM approver LIMIT 1"])))))

(defn active-keys [conn]
  (locking conn (query conn ["SELECT id, label, handle AS 'user-handle', cose FROM approver WHERE revoked = 0"])))

(defn device-dates [conn]
  (locking conn
    (merge-with merge
                (into {} (map (juxt :id #(select-keys % [:added_at])))
                      (query conn ["SELECT id, added_at FROM approver WHERE revoked = 0 AND added_at IS NOT NULL"]))
                (into {} (map (juxt :id #(select-keys % [:approved_at])))
                      (query conn [(str "SELECT times.id, times.approved_at FROM key_approval_times times "
                                        "LEFT JOIN approver ON times.id = approver.id WHERE approver.revoked IS NOT 1")])))))

(defn record-key-approval! [tx id now]
  (execute! tx [(str "INSERT INTO key_approval_times (id,approved_at) VALUES (?,?) "
                     "ON CONFLICT(id) DO UPDATE SET approved_at=excluded.approved_at") id now]))

(defn enroll-key!
  ([conn registration] (enroll-key! conn registration 2))
  ([conn {:keys [id label user-handle cose added-at]} limit]
   ;; Retire credential IDs, and keep the active label/ID selectors unambiguous.
   (pos? (execute! conn [(str "INSERT OR IGNORE INTO approver (id,label,handle,cose,added_at) SELECT ?,?,?,?,? "
                              "WHERE (SELECT COUNT(*) FROM approver WHERE revoked = 0) < ? "
                              "AND NOT EXISTS (SELECT 1 FROM approver WHERE revoked = 0 "
                              "AND (label IN (?,?) OR id = ?))")
                         id label user-handle cose added-at limit label id label]))))

(defn revoke-key! [conn key-id]
  (pos? (execute! conn ["UPDATE approver SET revoked = 1 WHERE revoked = 0 AND (id = ? OR label = ?)" key-id key-id])))

(defn revoked-key-ids [conn]
  (locking conn (into #{} (map :id) (query conn ["SELECT id FROM approver WHERE revoked = 1"]))))

(defn revoke-configured-key! [conn {:keys [id label user-handle cose]}]
  (pos? (execute! conn [(str "INSERT INTO approver (id,label,handle,cose,revoked) VALUES (?,?,?,?,1) "
                             "ON CONFLICT(id) DO UPDATE SET revoked = 1 WHERE revoked = 0")
                        id label user-handle cose])))

(defn audit-checkpoints [conn]
  (locking conn (query conn ["SELECT seq, digest FROM audit ORDER BY seq"])))
