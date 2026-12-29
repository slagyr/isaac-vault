(ns isaac.vault.store-spec
  (:require [isaac.vault.store :as sut]
            [speclj.core :refer :all]))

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
