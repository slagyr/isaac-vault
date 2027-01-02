(ns isaac.vault.activity-spec
  (:require [isaac.vault.activity :as sut]
            [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.time Instant ZoneId ZoneOffset)))

(def NOW (Instant/parse "2027-01-09T18:00:00Z"))
(def ORIGIN "https://approve.example:8443")
(def HOST {"Host" ["approve.example:8443"]})

(defn- rows [days] (mapcat second days))

(describe "Activity"
  (it "groups only matching uses on a local day, at the most recent use's time"
    (let [events [{:event :action/executed :action "login" :site "orchard" :time "2027-01-09T17:00:00Z"}
                  {:event :call/answered :site "orchard" :code 200 :time "2027-01-09T16:00:00Z"}
                  {:event :call/streamed :site "orchard" :outcome :used :time "2027-01-09T15:00:00Z"}
                  {:event :action/executed :action "login" :site "orchard" :time "2027-01-08T17:00:00Z"}]
          {:keys [days]} (sut/summarize NOW ZoneOffset/UTC events)]
      (should= ["Today" "Yesterday"] (mapv first days))
      (should= [["Signed in" "17:00" nil] ["Used a key" "16:00" 2] ["Signed in" "17:00" nil]]
               (mapv (juxt :what :time :times) (rows days)))))

  (it "uses the vault's local midnight and includes only today plus six previous dates"
    (let [zone (ZoneId/of "America/Los_Angeles")
          now (Instant/parse "2027-01-09T08:30:00Z")
          events (for [time ["2027-01-09T08:00:00Z" "2027-01-09T07:59:59Z"
                            "2027-01-03T08:00:00Z" "2027-01-03T07:59:59Z"]]
                   {:event :action/executed :action "checkout" :site "orchard" :time time})
          {:keys [days]} (sut/summarize now zone events)]
      (should= ["Today" "Yesterday" "2027-01-03"] (mapv first days))
      (should= ["00:00" "23:59" "00:00"] (mapv :time (rows days)))))

  (it "caps the displayed lines after grouping, without cutting off the last group's count"
    (let [entry {:event :request/denied :site "orchard" :time "2027-01-09T18:00:00Z"}
          use {:event :action/executed :action "login" :site "orchard" :time "2027-01-09T17:00:00Z"}
          first-lines (concat (repeat 199 entry) [use])
          exactly (sut/summarize NOW ZoneOffset/UTC (concat first-lines [use]))
          overflow (sut/summarize NOW ZoneOffset/UTC (concat first-lines [entry use]))]
      (should= 200 (count (rows (:days exactly))))
      (should-not (:more? exactly))
      (should= 200 (count (rows (:days overflow))))
      (should (:more? overflow))
      (should= 2 (:times (last (rows (:days overflow)))))))

  (it "keeps an approval visible through 250 failures of the same use"
    (let [approval {:event :request/approved :action "call" :site "orchard" :key "phone"
                    :time "2027-01-09T17:00:00Z"}
          failure {:event :call/answered :site "orchard" :code 429 :time "2027-01-09T17:01:00Z"}
          attempts (cons (assoc failure :time "2027-01-09T17:02:00Z") (repeat 249 failure))
          {:keys [days more?]} (sut/summarize NOW ZoneOffset/UTC (concat attempts [approval]))]
      (should= [["Failed" "Use a key" "17:02" 250] ["Approved" "Use a key" "17:00" nil]]
               (mapv (juxt :what :detail :time :times) (rows days)))
      (should-not more?)))

  (it "keeps failures of different actions, sites and days separate from each other and successes"
    (let [failure {:event :action/failed :site "orchard" :action "login" :time "2027-01-09T18:00:00Z"}
          events [failure (assoc failure :action "checkout") (assoc failure :site "garden")
                  (assoc failure :event :action/executed)
                  (assoc failure :time "2027-01-08T18:00:00Z")]
          {:keys [days]} (sut/summarize NOW ZoneOffset/UTC events)]
      (should= [4 1] (mapv (comp count second) days))
      (should= ["Failed" "Failed" "Failed" "Signed in" "Failed"] (mapv :what (rows days)))))

  (it "ignores unfinished requests, refusals, throttles, intermediate events and untimed entries"
    (let [events (for [event [:request/created :request/refused :request/throttled :sign-in/fill :session/collected :call/streamed]]
                   {:event event :site "orchard" :code 403 :time (str NOW)})]
      (should= [] (:days (sut/summarize NOW ZoneOffset/UTC (conj events {:event :request/denied :site "old"}))))))

  (it "uses the same guard and headers as Approved, without reading a request body"
    (with-open [service (broker/open! {:db-path ":memory:" :approval-origin ORIGIN :clock (constantly NOW)
                                      :mac-key (byte-array 32) :policy {} :vault (constantly nil)})]
      (let [read! #(throw (AssertionError. "must not read a body"))
            get! #(daemon/client-response service ORIGIN %1 %2 %3 read!)
            [status headers html] (get! "GET" "/activity" HOST)]
        (should= 200 status)
        (should= (second (get! "GET" "/approved" HOST)) headers)
        (should-contain "href=\"/activity\" aria-current=\"page\"" html)
        (should-not-contain "href=\"/devices\"" html)
        (doseq [headers [{} {"Host" ["other.example"]} {"Host" ["approve.example:8443" "approve.example:8443"]}
                         (assoc HOST "Origin" ["null"]) (assoc HOST "Origin" [ORIGIN ORIGIN])]]
          (should= 404 (first (get! "GET" "/activity" headers))))
        (should= 404 (first (get! "POST" "/activity" HOST))))))

  (it "shows only escaped names, even when the log contains extra fields and hostile text"
    (with-open [service (broker/open! {:db-path ":memory:" :approval-origin ORIGIN :clock (constantly NOW)
                                      :mac-key (byte-array 32) :policy {} :vault (constantly nil)})]
      (let [conn (:conn service)
            entry {:event :request/approved :action "login" :site "<orchard> & farm" :key "<phone>\""
                   :path "/private-path" :method "PRIVATE-METHOD" :code 567 :username "private-user"
                   :secret "private-secret" :credential "private-credential" :body "private-body" :id "req-198"}]
        (store/transaction! conn nil (constantly NOW) #(store/audit! % entry))
        (let [head (store/audit-head conn)
              [_ _ html] (daemon/client-response service ORIGIN "GET" "/activity" HOST (constantly nil))]
          (should-contain "&lt;orchard&gt; &amp; farm" html)
          (should-contain "&lt;phone&gt;&quot;" html)
          (should-not-contain "<orchard>" html)
          (doseq [field (vals (select-keys entry [:path :method :code :username :secret :credential :body :id]))]
            (should-not-contain (str field) html))
          (should= head (store/audit-head conn))))))
  )
