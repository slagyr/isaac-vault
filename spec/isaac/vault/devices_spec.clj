(ns isaac.vault.devices-spec
  (:require [clojure.string :as str]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.enrollment :as enrollment]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.time Instant)))

(def ORIGIN "https://approve.example:8443")
(def HOST {"Host" ["approve.example:8443"]})
(def SAME (assoc HOST "Origin" [ORIGIN]))
(def START (Instant/parse "2027-01-01T12:00:00Z"))
(def BOOTSTRAP "fixture-initial-code")

(defn- open! [now]
  (broker/open! {:db-path ":memory:" :approval-origin ORIGIN :clock #(deref now)
                 :enrollment {:code-hash (integrity/hash-edn BOOTSTRAP) :expires Long/MAX_VALUE}
                 :mac-key (byte-array 32) :policy {} :vault (constantly nil)}))

(defn- post! [service path body]
  (let [[status _ reply] (daemon/client-response service ORIGIN "POST" path SAME #(json/write-json body))]
    [status (json/read-json reply)]))

(defn- options! [service purpose label]
  (second (post! service "/devices/options" {:purpose purpose :label label})))

(defn- answer [options purpose label key]
  (let [challenge (get-in options ["publicKey" "challenge"])]
    {:purpose purpose :label label :challenge challenge
     :proof (json/read-json (auth/assertion key challenge ORIGIN))}))

(defn- confirm! [service body] (post! service "/devices/confirm" body))

(defn- add! [service label key]
  (get-in (confirm! service (answer (options! service "add" label) "add" label key)) [1 "code"]))

(defn- seed! [service & labels]
  (let [conn (:conn service)]
    (mapv (fn [label]
            (let [key (auth/create label)]
              (store/enroll-key! conn (:registration key) 10)
              key)) labels)))

(defn- registration [service code supplied-label key]
  (when-let [options (enrollment/begin! (:registration-ceremony service) code supplied-label)]
    (auth/attestation key (get options "publicKey") ORIGIN)))

(defn- race [f g]
  (let [start (promise) a (future @start (f)) b (future @start (g))]
    (deliver start true)
    [(deref a 5000 :timeout) (deref b 5000 :timeout)]))

(describe "Managing Devices"
  (with now (atom START))
  (with service (open! @now))
  (after (.close @service))
  (with phone (first (seed! @service "phone")))
  (before @phone)

  (it "lists old devices without an added date, without credential IDs, and with the Approved guards"
    (let [read! #(throw (AssertionError. "must not read a body"))
          get! #(daemon/client-response @service ORIGIN "GET" %1 %2 read!)
          [status headers html] (get! "/devices" HOST)]
      (should= 200 status)
      (should= headers (second (get! "/approved" HOST)))
      (should-contain "phone" html)
      (should-contain "Not used yet" html)
      (should-not-contain "Added " html)
      (should-not-contain (get-in @phone [:registration :id]) html)
      (doseq [headers [{} (assoc HOST "Origin" ["null"]) (assoc HOST "Host" ["other.example"])]]
        (should= 404 (first (get! "/devices" headers))))))

  (it "refuses device and registration posts without the exact origin and host before reading the body"
    (doseq [path ["/devices/options" "/devices/confirm" "/register/options" "/register"]
            headers [HOST (assoc SAME "Origin" [ORIGIN ORIGIN]) (assoc SAME "Host" ["elsewhere.example"])]]
      (should= 403 (first (daemon/client-response @service ORIGIN "POST" path headers
                            #(throw (AssertionError. "must not read a body")))))))

  (it "never dispatches device actions from the agent API"
    (doseq [op ["devices" "add-key" "remove-key"]]
      (should= {:error "invalid request"} ((requiring-resolve 'isaac.vault.api/agent) @service
                                           (json/write-json {:op op :label "tablet"})))))

  (it "uses only the signed name, records who enrolled it, and does not store the code in plaintext"
    (let [code (add! @service "tablet" @phone)
          key (auth/create "different-name")
          ceremony (:ceremony (:registration-ceremony @service))]
      (should (re-matches #"(?:[0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}" code))
      (let [compact (str/replace code "-" "")]
        (should= (integrity/hash-edn compact) (:code-hash @ceremony))
        (should-not-contain compact (pr-str @ceremony)))
      (let [typed (str " " (str/replace (str/lower-case code) "-" " ") " ")
            proof (registration @service typed "different-name" key)]
        (should= "registered" (enrollment/finish! (:registration-ceremony @service) code proof))
        (should= #{"phone" "tablet"} (set (map :label (store/active-keys (:conn @service)))))
        (should= {:event :key/registered :key "tablet" :by "phone" :time (str START)}
                 (last (store/audit-events (:conn @service)))))))

  (it "reads O as zero and I or L as one at both registration steps"
    (let [enrollment (:registration-ceremony @service)
          code (with-redefs [enrollment/-new-page-code (constantly "011A23456789BCDE")]
                 (add! @service "tablet" @phone))
          proof (registration @service "oilA-2345 6789 bcde" nil (auth/create "tablet"))]
      (should= "011A-2345-6789-BCDE" code)
      (should proof)
      (should= "registered" (enrollment/finish! enrollment "oLiA23456789bcde" proof))))

  (it "does not replay a signed answer even when the authenticator has a zero counter"
    (let [challenge (get-in (options! @service "add" "tablet") ["publicKey" "challenge"])
          body {:purpose "add" :label "tablet" :challenge challenge
                :proof (json/read-json (auth/assertion @phone challenge ORIGIN 0 5))}]
      (should= 200 (first (confirm! @service body)))
      (should= 403 (first (confirm! @service body)))))

  (it "does not accept an answer for another purpose, name, origin, or without user verification"
    (seed! @service "tablet")
    (doseq [[purpose label origin flags] [["remove" "spare" ORIGIN 5] ["add" "changed" ORIGIN 5]
                                         ["add" "spare" "https://approve.example" 5] ["add" "spare" ORIGIN 1]]]
      (let [challenge (get-in (options! @service "add" "spare") ["publicKey" "challenge"])
            proof (auth/assertion @phone challenge origin 1 flags)]
        (should= 403 (first (confirm! @service {:purpose purpose :label label :challenge challenge
                                                :proof (json/read-json proof)}))))))

  (it "expires the signed challenge"
    (let [body (answer (options! @service "add" "tablet") "add" "tablet" @phone)]
      (swap! @now #(.plusSeconds ^Instant % 300))
      (should= 403 (first (confirm! @service body)))))

  (it "replaces the previous code and clears the new code after five wrong attempts across both endpoints"
    (let [old (add! @service "old" @phone)
          code (add! @service "new" @phone)
          enrollment (:registration-ceremony @service)
          proof (registration @service code nil (auth/create "new"))]
      (should (not= old code))
      (should-be-nil (enrollment/begin! enrollment old nil)) ; attempt 1
      (dotimes [_ 2] (should-be-nil (enrollment/begin! enrollment "wrong" nil)))
      (should= "refused" (enrollment/finish! enrollment "wrong" proof))
      (should (enrollment/begin! enrollment code nil))
      (should-be-nil (enrollment/begin! enrollment "wrong" nil))
      (should-be-nil (enrollment/begin! enrollment code nil))))

  (it "does not restore a page code on restart"
    (let [code (add! @service "tablet" @phone)
          reopened (enrollment/open (:conn @service) ORIGIN
                     {:code-hash (integrity/hash-edn BOOTSTRAP) :expires Long/MAX_VALUE} (constantly 0))]
      (should-be-nil (enrollment/begin! reopened code "tablet"))))

  (it "allows only one racing removal, including self-removal"
    (let [[tablet] (seed! @service "tablet")
          a (answer (options! @service "remove" "phone") "remove" "phone" @phone)
          b (answer (options! @service "remove" "tablet") "remove" "tablet" tablet)]
      (should= [200 403] (sort (map first (race #(confirm! @service a) #(confirm! @service b)))))
      (should= 1 (count (store/active-keys (:conn @service))))))

  (it "keeps a removal answer bound to the original device when a label is reused"
    (let [[tablet] (seed! @service "tablet")
          before (answer (options! @service "remove" "tablet") "remove" "tablet" @phone)
          remove (answer (options! @service "remove" "tablet") "remove" "tablet" tablet)]
      (should= 200 (first (confirm! @service remove)))
      (should= "tablet" (:by (last (store/audit-events (:conn @service)))))
      (let [code (add! @service "tablet" @phone)
            proof (registration @service code nil (auth/create "tablet"))]
        (should= "registered" (enrollment/finish! (:registration-ceremony @service) code proof)))
      (should= 403 (first (confirm! @service before)))
      (should= 2 (count (store/active-keys (:conn @service))))))

  (it "voids pending registration options when their issuing device is removed on the page"
    (let [[tablet] (seed! @service "tablet")
          code (add! @service "spare" tablet)
          proof (registration @service code nil (auth/create "spare"))
          enrollment (:registration-ceremony @service)]
      (should proof)
      (should= 200 (first (confirm! @service (answer (options! @service "remove" "tablet") "remove" "tablet" @phone))))
      (should-be-nil @(:ceremony enrollment))
      (should= "refused" (enrollment/finish! enrollment code proof))))

  (it "voids a page code when root removes the issuing device"
    (let [[tablet] (seed! @service "tablet")
          code (add! @service "spare" tablet)
          enrollment (:registration-ceremony @service)]
      (should= {:ok true} (daemon/admin-reply @service nil (json/write-json {:op "revoke-key" :id "tablet"})))
      (should-be-nil @(:ceremony enrollment))
      (should-be-nil (enrollment/begin! enrollment code nil))))

  (it "keeps a code issued by a device that remains active"
    (seed! @service "tablet")
    (let [code (add! @service "spare" @phone)
          proof (registration @service code nil (auth/create "spare"))]
      (should (broker/revoke-key! @service "tablet"))
      (should= "registered" (enrollment/finish! (:registration-ceremony @service) code proof))))

  (it "rechecks the issuer's credential inside registration even if its label was reused"
    (let [[tablet] (seed! @service "tablet")
          code (add! @service "spare" tablet)
          proof (registration @service code nil (auth/create "spare"))
          replacement (:registration (auth/create "tablet"))
          transaction! store/transaction!]
      (should proof)
      ;; Model a committed store change after verification but before the registration transaction starts.
      (with-redefs [store/transaction! (fn [conn witness! clock register!]
                                        (transaction! conn nil clock
                                          (fn [tx]
                                            (store/revoke-key! tx (get-in tablet [:registration :id]))
                                            (store/enroll-key! tx replacement 10)))
                                        (transaction! conn witness! clock register!))]
        (should= "refused" (enrollment/finish! (:registration-ceremony @service) code proof)))
      (should= #{(:id replacement) (get-in @phone [:registration :id])}
               (set (map :id (store/active-keys (:conn @service)))))))

  (it "never registers a racing enrollment after its issuer's removal"
    (let [[tablet] (seed! @service "tablet")
          code (add! @service "spare" tablet)
          proof (registration @service code nil (auth/create "spare"))
          [removed result] (race #(broker/revoke-key! @service "tablet")
                                 #(enrollment/finish! (:registration-ceremony @service) code proof))
          events (mapv :event (store/audit-events (:conn @service)))]
      (should= true removed)
      (should= (case result
                 "registered" [:key/registered :key/revoked]
                 "refused" [:key/revoked])
               events)))

  (it "expires a page code at five minutes even when its registration options are ready"
    (let [code (add! @service "spare" @phone)
          proof (registration @service code nil (auth/create "spare"))]
      (should proof)
      (swap! @now #(.plusSeconds ^Instant % 300))
      (should= "refused" (enrollment/finish! (:registration-ceremony @service) code proof))))

  (it "allows only one racing registration for the tenth slot and never an eleventh device"
    (apply seed! @service (map #(str "device-" %) (range 8)))
    (let [code (add! @service "tenth" @phone)
          proof (registration @service code nil (auth/create "tenth"))
          finish #(enrollment/finish! (:registration-ceremony @service) code proof)]
      (should= ["refused" "registered"] (sort (race finish finish)))
      (should= 10 (count (store/active-keys (:conn @service))))
      (should= "refused" (get (options! @service "add" "eleventh") "status"))))

  (it "preserves the root limit and reports the exact active count above two"
    (let [root! #(daemon/admin-reply @service nil (json/write-json {:op "add-key" :code-hash (integrity/hash-edn BOOTSTRAP)}))]
      (should= {:status "issued"} (root!))
      (seed! @service "tablet")
      (should-be-nil (enrollment/begin! (:registration-ceremony @service) BOOTSTRAP "spare"))
      (should= "full" (:status (root!)))
      (seed! @service "spare")
      (should= {:status "full" :active 3} (root!)))))
