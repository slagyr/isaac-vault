(ns isaac.vault.approval-message-spec
  (:require [isaac.vault.api :as api]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.json :as json]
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

(defn- approve-passkey! [service phone {:keys [id]}]
  (let [options (broker/challenge-options service id)
        challenge (get-in (json/read-json options) ["publicKey" "challenge"])]
    (broker/approve! service id (auth/assertion phone challenge ORIGIN))))

(defn- advance! [clock seconds]
  (swap! clock #(.plusSeconds ^Instant % seconds)))

(describe "Approval messages"
  (with clock (atom (Instant/parse "2027-01-01T12:00:00Z")))
  (with options {:db-path ":memory:" :approval-origin ORIGIN :clock #(deref @clock)
                 :mac-key (byte-array 32) :policy POLICY
                 :vault (fn [& _] (throw (AssertionError. "unexpected vault read")))
                 :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}})
  (with phone (auth/create "fixture"))
  (with approving-service
    (broker/open! (assoc @options :credentials [(:registration @phone)]
                                 :vault {"fixture-ref" {:username "fruit" :password "fixture" :key "fruit-key"}})))
  (with service (broker/open! @options))
  (after (.close ^Closeable @service) (.close ^Closeable @approving-service))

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
      (should= "runner wants to use the key for orchard until you end it. Approve within 5 minutes:"
               (:message (notice @service id)))))

  (it "only uses a crew name if the entire name matches the notification alphabet and length"
    (let [service @service
          message #(->> (login! service %) :id (notice service) :message)]
      (should-start-with "Runner_2 - orchard wants to " (message "Runner_2 - orchard"))
      (doseq [crew ["Team https://orchard.example" "-runner" (apply str (repeat 41 "a"))]]
        (should-start-with "An agent wants to " (message crew)))))

  (it "leaves an unsafe configured vault name out of the message"
    (with-open [service (broker/open! (assoc @options :name "Marigold https://orchard.example"))]
      (should-start-with "scrapper wants to " (:message (notice service (:id (login! service "scrapper")))))))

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

  (it "keeps a quiet request pending and scopes quiet by action, site and checkout maximum"
    (let [service @service]
      (checkout! service 50)
      (login! service "scrapper")
      (advance! @clock 300)
      (let [same (checkout! service 50)]
        (should= "pending" (:status (broker/status service (:id same))))
        (should= true (quiet? service same)))
      (should= false (quiet? service (checkout! service 100)))
      (should= true (quiet? service (login! service "runner")))
      (should= false (quiet? service (broker/request! service "login" {:site "logbook" :crew "scrapper"})))
      (should= false (quiet? service (broker/request! service "call" {:site "orchard" :crew "scrapper"})))))

  (it "keeps all repeats quiet while the first notification is still waiting and after it expires"
    (let [service @service
          first-ask (login! service "scrapper")]
      (advance! @clock 299)
      (let [repeats (repeatedly 2 #(login! service "scrapper"))]
        (should= [false true true] (mapv #(quiet? service %) (cons first-ask repeats)))
        (advance! @clock 1)
        (should= true (quiet? service (login! service "scrapper")))
        (should= [true true] (mapv #(quiet? service %) repeats)))))

  (it "shares the notification window across local passes and socket crews"
    (let [service @service]
      (local-call! service "runner")
      (should= true (quiet? service (local-call! service "scrapper")))
      (should= true (quiet? service (broker/request! service "call" {:site "orchard" :crew "runner"})))
      (advance! @clock 300)
      (should= true (quiet? service (local-call! service "runner")))))

  (it "keeps recent denials but forgets the oldest when the history fills up"
    (with-open [service (broker/open! (assoc @options :per-action-per-minute 1100))]
      (doseq [maximum (range 1 1026)]
        (broker/deny! service (:id (checkout! service maximum))))
      (should= true (quiet? service (checkout! service 1025)))
      (should= false (quiet? service (checkout! service 1)))))

  (it "leaves every waiting repeat quiet after denying the loud request"
    (let [service @service
          lead (login! service "scrapper")
          waiting [(login! service "runner") (login! service "batch")]]
      (should= "denied" (broker/deny! service (:id lead)))
      (should= [true true] (mapv #(quiet? service %) waiting))))

  (it "mutes the still-waiting lead when a quiet repeat is denied"
    (let [service @service
          lead (login! service "scrapper")
          denied (login! service "runner")
          waiting (login! service "batch")]
      (should= "denied" (broker/deny! service (:id denied)))
      (should= [true true] (mapv #(quiet? service %) [lead waiting]))))

  (it "moves the notification to the oldest waiting request when approval leaves a newer one loud"
    (let [service @approving-service]
      (login! service "scrapper")
      (advance! @clock 3599)
      (let [oldest (login! service "runner")]
        (advance! @clock 1)
        (let [newer (login! service "batch")
              terminal (login! service "helper")]
          (should= [true false true] (mapv #(quiet? service %) [oldest newer terminal]))
          (should= "approved" (broker/approve-terminal! service (:id terminal) (constantly true)))
          (should= [false true] (mapv #(quiet? service %) [oldest newer]))))))

  (it "promotes only the oldest waiting request after a passkey approval, even across a digit boundary"
    (let [service @approving-service]
      (dotimes [_ 7] (broker/deny! service (:id (checkout! service 100))) (advance! @clock 60))
      (let [lead (login! service "scrapper")
            waiting [(login! service "runner") (login! service "batch")]]
        (should= ["req-9" "req-10"] (mapv :id waiting))
        (should= "approved" (approve-passkey! service @phone lead))
        (should= [false true] (mapv #(quiet? service %) waiting)))))

  (it "promotes only the oldest waiting request after a terminal approval and starts a fresh hour"
    (let [service @approving-service
          lead (checkout! service 50)]
      (advance! @clock 60)
      (let [waiting [(checkout! service 50) (checkout! service 50)]]
        (should= "approved" (broker/approve-terminal! service (:id lead) (constantly true)))
        (should= [false true] (mapv #(quiet? service %) waiting)))
      (advance! @clock 3540)
      (should= true (quiet? service (checkout! service 50)))
      (advance! @clock 60)
      (should= false (quiet? service (checkout! service 50)))))

  (it "promotes the oldest waiting request when an existing approval is reused after a denial"
    (let [service @approving-service
          lead (login! service "scrapper")
          denied (login! service "runner")
          waiting [(login! service "batch") (login! service "runner")]]
      (should= "approved" (approve-passkey! service @phone lead))
      (should= "denied" (broker/deny! service (:id denied)))
      (should= [true true] (mapv #(quiet? service %) waiting))
      (should= "approved" (:status (login! service "scrapper")))
      (should= [false true] (mapv #(quiet? service %) waiting))))

  (it "promotes the oldest waiting API request when a request finds an existing approval"
    (let [service @approving-service
          lead (local-call! service "runner")
          denied (local-call! service "scrapper")
          waiting [(local-call! service "batch") (local-call! service "helper")]]
      (should= "approved" (approve-passkey! service @phone lead))
      (should= "denied" (broker/deny! service (:id denied)))
      (should= {:id (:id lead) :status "approved"}
               (broker/request! service "call" {:site "orchard" :crew "scrapper"}))
      (should= [false true] (mapv #(quiet? service %) waiting))))

  (it "promotes the oldest waiting API request when a program claims an existing approval"
    (let [service @approving-service
          lead (local-call! service "runner")
          denied (local-call! service "scrapper")
          waiting [(local-call! service "batch") (local-call! service "helper")]]
      (should= "approved" (approve-passkey! service @phone lead))
      (should= "denied" (broker/deny! service (:id denied)))
      (let [{:keys [intent grant]} (broker/prepare-stream! service "orchard" {:method "POST" :path "/fruit"} "runner")
            stop! (constantly nil)]
        (should= [true true] (mapv #(quiet? service %) waiting))
        (should (broker/claim-stream! service intent grant stop! (volatile! nil)))
        (broker/finish-stream! service stop!))
      (should= [false true] (mapv #(quiet? service %) waiting))))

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
