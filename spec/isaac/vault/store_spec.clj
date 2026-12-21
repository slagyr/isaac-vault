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
