(ns isaac.vault.store-spec
  (:require [isaac.vault.integrity :as integrity]
            [isaac.vault.store :as sut]
            [speclj.core :refer :all])
  (:import (java.time Instant)))

(describe "Broker storage"
  (it "rolls back an audit append when a transaction fails"
    (with-open [conn (sut/open! ":memory:")]
      (should-throw IllegalStateException
                    (sut/transaction! conn (fn [tx] (sut/audit! tx {:event :test/created})
                                             (throw (IllegalStateException.)))))
      (should= [] (sut/audit-events conn))))

  (it "can compare the log to a checkpoint held outside SQLite"
    (with-open [conn (sut/open! ":memory:")]
      (sut/transaction! conn #(sut/audit! % {:event :test/created}))
      (let [head (sut/audit-head conn)]
        (sut/transaction! conn #(sut/audit! % {:event :test/finished}))
        (should= {:ok true} (sut/verify-audit conn head))
        (sut/execute! conn ["DELETE FROM audit"])
        (should= {:ok false :entry 1} (sut/verify-audit conn head)))))

  (it "indexes time without editing any existing entries or invalidating their witnessed digests"
    (let [path (java.io.File/createTempFile "vault-old-audit-" ".db")
          old-body "{:event :request/denied}"
          stream-body "{:event :call/streamed, :site \"orchard\", :code 200, :time \"2027-01-01T10:00:00Z\"}"
          first-digest (integrity/hash-edn ["audit/v1" 1 nil old-body])
          stream-digest (integrity/hash-edn ["audit/v1" 2 first-digest stream-body])
          stamp (Instant/parse "2027-01-01T11:00:00Z")]
      (try
        (with-open [legacy (java.sql.DriverManager/getConnection (str "jdbc:sqlite:" path))]
          (sut/execute! legacy ["CREATE TABLE audit (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL)"])
          (sut/execute! legacy ["INSERT INTO audit VALUES (1,?,?), (2,?,?)" old-body first-digest stream-body stream-digest]))
        (with-open [conn (sut/open! (str path))]
          (sut/transaction! conn nil (constantly stamp) #(sut/audit! % {:event :request/approved :time "not from the clock"}))
          (should= [old-body stream-body] (mapv :body (sut/query conn ["SELECT body FROM audit ORDER BY seq LIMIT 2"])))
          (should= {:ok true} (sut/verify-audit conn {:seq 2 :digest stream-digest}))
          (should= ["2027-01-01T11:00:00Z" "2027-01-01T10:00:00Z"]
                   (mapv :time (reduce conj [] (sut/audit-window conn 0 Long/MAX_VALUE)))))
        (with-open [conn (sut/open! (str path))]
          (should= 2 (count (reduce conj [] (sut/audit-window conn 0 Long/MAX_VALUE)))))
        (finally (.delete path)))))

  (it "reads only the time window in reverse timestamp order even when the clock went back"
    (with-open [conn (sut/open! ":memory:")]
      (doseq [[millis id] [[250 "first"] [50 "old"] [150 "second"] [250 "latest"] [300 "future"]]]
        (sut/transaction! conn nil #(Instant/ofEpochMilli millis) #(sut/audit! % {:event :test/created :id id})))
      (should= ["latest" "first" "second"]
               (mapv :id (reduce conj [] (sut/audit-window conn 100 300))))))

  (it "takes the activity snapshot head under the writer's connection lock"
    (with-open [conn (sut/open! ":memory:")]
      (let [head-locked? (volatile! false)
            head sut/audit-head]
        (with-redefs [sut/audit-head (fn [db]
                                      (vreset! head-locked? (Thread/holdsLock db))
                                      (head db))]
          (should= [] (into [] (sut/audit-window conn 0 100))))
        (should @head-locked?))))

  (it "paginates through timestamp ties without decoding older rows or a second batch after early termination"
    (with-open [conn (sut/open! ":memory:")]
      (sut/transaction! conn nil #(Instant/ofEpochMilli 10) #(sut/audit! % {:event :old}))
      (sut/transaction! conn nil #(Instant/ofEpochMilli 100)
        (fn [tx] (doseq [id (range 130)] (sut/audit! tx {:event :new :id id}))))
      ;; Invalid bodies outside the range must not be read; the second page must
      ;; also remain untouched when the caller has already stopped reducing.
      (sut/execute! conn ["UPDATE audit SET body = '{' WHERE seq IN (1, 2)"])
      (should= (range 129 0 -1) (map :id (into [] (take 129) (sut/audit-window conn 100 101))))
      (should= [129] (mapv :id (into [] (take 1) (sut/audit-window conn 100 101))))))

  (it "reports the first edited entry rather than a subsequent link"
    (with-open [conn (sut/open! ":memory:")]
      (sut/transaction! conn #(sut/audit! % {:event :test/created}))
      (sut/transaction! conn #(sut/audit! % {:event :test/finished}))
      (sut/execute! conn ["UPDATE audit SET body = ? WHERE seq = 1" "{}"])
      (should= {:ok false :entry 1} (sut/verify-audit conn nil))))

  (it "ships a checkpoint for each committed entry and never publishes rolled-back entries"
    (with-open [conn (sut/open! ":memory:")]
      (let [published (atom [])
            publish! #(swap! published conj %)]
        (should-throw IllegalStateException
                      (sut/transaction! conn publish! (fn [tx]
                                                        (sut/audit! tx {:event :test/rolled-back})
                                                        (throw (IllegalStateException.)))))
        (sut/transaction! conn publish! (fn [tx]
                                         (sut/audit! tx {:event :test/created})
                                         (sut/audit! tx {:event :test/finished})))
        (should= [1 2] (mapv :seq @published))
        (should= (sut/audit-head conn) (last @published)))))
  )

(describe "Approver key storage"
  (it "upgrades a single-key database without forgetting its revoked credential"
    (let [path (java.io.File/createTempFile "vault-legacy-" ".db")]
      (try
        (with-open [legacy (java.sql.DriverManager/getConnection (str "jdbc:sqlite:" path))]
          (sut/execute! legacy [(str "CREATE TABLE approver (slot INTEGER PRIMARY KEY CHECK (slot = 1), "
                                     "id TEXT NOT NULL, label TEXT NOT NULL, handle TEXT NOT NULL, cose TEXT NOT NULL, "
                                     "revoked INTEGER NOT NULL DEFAULT 0)")])
          (sut/execute! legacy ["INSERT INTO approver VALUES (1,'retired-id','phone','handle','cose',1)"]))
        (with-open [conn (sut/open! (str path))]
          (should (sut/enrolled? conn))
          (should= [] (sut/active-keys conn))
          (should-not (sut/enroll-key! conn {:id "retired-id" :label "phone" :user-handle "handle" :cose "cose"})))
        (finally (.delete path)))))

  (it "keeps both keys after an upgrade and reopen and frees only a revoked slot"
    (let [path (java.io.File/createTempFile "vault-keys-" ".db")
          key (fn [id label] {:id id :label label :user-handle "handle" :cose "cose"})
          phone (key "phone-id" "phone")
          tablet (key "tablet-id" "tablet")
          spare (key "spare-id" "phone")]
      (try
        (with-open [legacy (java.sql.DriverManager/getConnection (str "jdbc:sqlite:" path))]
          (sut/execute! legacy [(str "CREATE TABLE approver (slot INTEGER PRIMARY KEY CHECK (slot = 1), "
                                     "id TEXT NOT NULL, label TEXT NOT NULL, handle TEXT NOT NULL, cose TEXT NOT NULL, "
                                     "revoked INTEGER NOT NULL DEFAULT 0)")])
          (sut/execute! legacy ["INSERT INTO approver VALUES (1,'phone-id','phone','handle','cose',0)"]))
        (with-open [conn (sut/open! (str path))]
          (should= [phone] (sut/active-keys conn))
          (should-not (sut/enroll-key! conn spare))
          (should-not (sut/enroll-key! conn (assoc tablet :label (:id phone))))
          (should (sut/enroll-key! conn tablet))
          (should-not (sut/enroll-key! conn (assoc spare :label "spare"))))
        (with-open [conn (sut/open! (str path))]
          (should= #{phone tablet} (set (sut/active-keys conn)))
          (should (sut/revoke-key! conn "phone"))
          (should (sut/enroll-key! conn spare))
          (should= #{tablet spare} (set (sut/active-keys conn))))
        (finally (.delete path))))))
