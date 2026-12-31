(ns isaac.vault.approval-duration-spec
  (:require [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.json :as json]
            [isaac.vault.main :as cli]
            [speclj.core :refer :all]))

(def ORIGIN "https://approval.example:8443")
(def EXPECTED ["Passkey approval is for this request only."
               "Passkey approval lasts until revoked."
               "Passkey approval lasts 1 second."
               "Passkey approval lasts 1 hour, 1 minute, 1 second."
               "Passkey approval lasts 30 days."])

(defn- preview [policy inspect]
  (let [settings {:db-path ":memory:" :approval-origin ORIGIN :credentials [] :mac-key (byte-array 32)
                  :policy {["login" "orchard"] (merge {:ref "fruits" :pin "https://orchard.example"} policy)}
                  :vault (constantly nil) :executor {:navigate! (constantly nil) :perform! (constantly true)}}]
    (with-open [broker (broker/open! settings)]
      (inspect broker (:id (broker/request! broker "login" {:site "orchard"}))))))

(defn- page-duration [broker id]
  (let [[status _ html] (daemon/client-response broker ORIGIN "GET" (str "/approval/" id)
                                                {"Host" ["approval.example:8443"]} (constantly nil))]
    (should= 200 status)
    (re-find #"Passkey approval [^.]+\." html)))

(defn- terminal-prompt [broker id]
  (let [prompt (atom nil)
        pending! #(json/read-json
                    (json/write-json (daemon/terminal-reply broker nil (json/write-json {:op "pending" :id %}))))]
    (cli/terminal-command! {:terminal? (constantly true) :pending! pending!
                            :read-passphrase! (fn [text] (reset! prompt text) nil)
                            :approve! (fn [& _] (throw (AssertionError. "approved without a passphrase")))}
                           ["approve" id])
    @prompt))

(describe "Approval duration disclosures"
  (with policies [{:tier :per-use} {:tier :standing}
                  {:tier :lease :lease-seconds 1} {:tier :lease :lease-seconds 3661}])

  (it "shows the duration of every passkey policy tier on the approval page"
    (should= (pop EXPECTED) (mapv #(preview % page-duration) @policies)))

  (it "says a terminal approval is one-time and explains each passkey tier before asking for a passphrase"
    (let [expected (mapv #(str "log in to orchard. Terminal approval is for this request only. "
                               % " Approver passphrase: ") (pop EXPECTED))]
      (should= expected (mapv #(preview % terminal-prompt) @policies))))

  (it "discloses the full 30 days on the approval page and at the terminal"
    (let [policy {:tier :lease :lease-seconds 2592000}]
      (should= (peek EXPECTED) (preview policy page-duration))
      (should-contain (peek EXPECTED) (preview policy terminal-prompt))))
  )
