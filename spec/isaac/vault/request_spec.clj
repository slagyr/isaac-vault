(ns isaac.vault.request-spec
  (:require [isaac.vault.request :as sut]
            [speclj.core :refer :all]))

(describe "Named requests"
  (it "rejects unknown actions without echoing input"
    (should= {:error "unknown action"} (sut/validate "unexpected" {:site "orchard"})))

  (it "does not accept a caller's grant tier"
    (should= {:error "invalid params"} (sut/validate "login" {:site "orchard" :tier "standing"})))

  (it "expects checkout limits as positive whole dollar amounts"
    (doseq [limit [0 -1 1.5 "50" nil]]
      (should= {:error "invalid params"} (sut/validate "checkout" {:site "orchard" :max limit}))))

  (it "generates the human summary from typed params"
    (should= "checkout on orchard, at most $50"
             (sut/summary (sut/validate "checkout" {:site "orchard" :max 50}))))
  )
