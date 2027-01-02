(ns isaac.vault.approval-message-spec
  (:require [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [speclj.core :refer :all])
  (:import (java.io Closeable)
           (java.time Instant)))

(def ORIGIN "https://approve.example:8443")
(def FIXTURE {:ref "fixture-ref" :pin "https://orchard.example"})
(def POLICY {["login" "orchard"]   (assoc FIXTURE :tier :lease :lease-seconds 3660)
             ["login" "logbook"]   (assoc FIXTURE :tier :standing)
             ["checkout" "orchard"] (assoc FIXTURE :tier :per-use)
             ["call" "orchard"]    (assoc FIXTURE :tier :standing :header "X-Api-Key" :allowed-calls [["POST" "/fruit"]])})

(defn- notice [service id]
  (let [[status rows] (api/client service "GET" "/pending" nil)]
    (should= 200 status)
    (first (filter #(= id (:id %)) rows))))

(defn- quiet? [service reply]
  (:quiet (notice service (:id reply))))

(defn- login! [service crew]
  (broker/request! service "login" {:site "orchard" :crew crew}))

(defn- checkout! [service max]
  (broker/request! service "checkout" {:site "orchard" :crew "scrapper" :max max}))

(defn- local-call! [service pass-name]
  (:reply (broker/prepare-stream! service "orchard" {:method "POST" :path "/fruit"} pass-name)))

(defn- advance! [clock seconds]
  (swap! clock #(.plusSeconds ^Instant % seconds)))

(describe "Approval messages"
  (with clock (atom (Instant/parse "2027-01-01T12:00:00Z")))
  (with options {:db-path ":memory:" :approval-origin ORIGIN :clock #(deref @clock)
                 :mac-key (byte-array 32) :policy POLICY
                 :vault (fn [& _] (throw (AssertionError. "unexpected vault read")))
                 :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}})
  (with service (broker/open! @options))
  (after (.close ^Closeable @service))

  (it "uses the vault name, the page's policy length, and the minutes still left"
    (with-open [service (broker/open! (assoc @options :name "Marigold"))]
      (let [{:keys [id]} (login! service "scrapper")]
        (advance! @clock 259)
        (should= {:id id :summary "log in to orchard" :expires "2027-01-01T12:05:00Z"
                  :message "Marigold vault: scrapper wants to sign in to orchard for 1 hour, 1 minute. Approve within 1 minute:"
                  :quiet false}
                 (notice service id)))))

  (it "shows a local-address pass name and leaves out the destination and key details"
    (let [{:keys [id]} (local-call! @service "runner")]
      (should= "runner wants to use the key for orchard until I end it. Approve within 5 minutes:"
               (:message (notice @service id)))))

  (it "describes the checkout maximum and one-time length"
    (let [{:keys [id]} (checkout! @service 50)]
      (should= "scrapper wants to check out on orchard once, at most $50. Approve within 5 minutes:"
               (:message (notice @service id)))))

  (it "mutes for one hour from a denial even if the denied request was quiet"
    (let [service @service
          first-ask (login! service "scrapper")]
      (should= false (quiet? service first-ask))
      (advance! @clock 300)
      (let [repeat-ask (login! service "scrapper")]
        (should= true (quiet? service repeat-ask))
        (should= "denied" (broker/deny! service (:id repeat-ask))))
      (advance! @clock 3599)
      (should= true (quiet? service (login! service "scrapper")))
      (advance! @clock 1)
      (should= false (quiet? service (login! service "scrapper")))))

  (it "keeps a quiet request pending and scopes quiet to the same asker, action, site and checkout maximum"
    (let [service @service]
      (checkout! service 50)
      (login! service "scrapper")
      (advance! @clock 300)
      (let [same (checkout! service 50)]
        (should= "pending" (:status (broker/status service (:id same))))
        (should= true (quiet? service same)))
      (should= false (quiet? service (checkout! service 100)))
      (should= false (quiet? service (login! service "runner")))
      (should= false (quiet? service (broker/request! service "login" {:site "logbook" :crew "scrapper"})))
      (should= false (quiet? service (broker/request! service "call" {:site "orchard" :crew "scrapper"})))))

  (it "does not let an overlapping open request hide a previous unanswered expiry"
    (let [service @service]
      (login! service "scrapper")
      (advance! @clock 299)
      (should= false (quiet? service (login! service "scrapper")))
      (advance! @clock 1)
      (should= true (quiet? service (login! service "scrapper")))))

  (it "does not share local-pass quiet history with other passes or socket crews"
    (let [service @service]
      (local-call! service "runner")
      (advance! @clock 300)
      (should= true (quiet? service (local-call! service "runner")))
      (should= false (quiet? service (local-call! service "scrapper")))
      (should= false (quiet? service (broker/request! service "call" {:site "orchard" :crew "runner"})))))

  (it "keeps recent denials but forgets the oldest when the history fills up"
    (with-open [service (broker/open! (assoc @options :per-action-per-minute 1100))]
      (broker/deny! service (:id (login! service "scrapper")))
      (dotimes [i 1024]
        (broker/deny! service (:id (login! service (str "runner-" i)))))
      (should= true (quiet? service (login! service "runner-1023")))
      (should= false (quiet? service (login! service "scrapper")))))

  (it "clears the denial history when a quiet request gets terminal approval"
    (with-open [service (broker/open! (assoc @options :vault {"fixture-ref" {:password "fixture"}}))]
      (broker/deny! service (:id (checkout! service 50)))
      (let [repeat-ask (checkout! service 50)]
        (should= true (quiet? service repeat-ask))
        (should= "approved" (broker/approve-terminal! service (:id repeat-ask) (constantly true))))
      (should= false (quiet? service (checkout! service 50)))))

  (it "starts with no notice history when a broker is opened"
    (broker/deny! @service (:id (login! @service "scrapper")))
    (with-open [fresh (broker/open! @options)]
      (should= false (quiet? fresh (login! fresh "scrapper")))))
  )
