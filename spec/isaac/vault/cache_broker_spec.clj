(ns isaac.vault.cache-broker-spec
  (:require [isaac.vault.api :as api]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.broker :as broker]
            [isaac.vault.call-http :as http]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.execution :as execution]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.time Instant)))

(def ORIGIN "https://approve.example")
(def APPROVALS {"short" 5 "long" 10})
(defn- call-policy [seconds]
  {:tier :lease :lease-seconds seconds :ref "fruit" :pin "https://api.example" :header "X-Api-Key"
   :allowed-calls [["POST" "/fruit"]]})

(defn- approve! [service key id]
  (let [challenge (get-in (json/read-json (broker/challenge-options service id)) ["publicKey" "challenge"])]
    (should= "approved" (broker/approve! service id (auth/assertion key challenge ORIGIN)))))

(defn- invoke! [service site] (broker/call! service site {:method "POST" :path "/fruit"}))
(defn- ask! [service action site] (:id (broker/request! service action {:site site})))
(defn- guide! [service op & [field]]
  (api/agent service (json/write-json (cond-> {:op op :id "s-1"} field (assoc :with field :on 1)))))

(describe "Remembering credentials at the broker boundary"
  (with clock (atom (Instant/parse "2026-12-29T12:00:00Z")))
  (with first-key (auth/create "fixture-first"))
  (with second-key (auth/create "fixture-second"))
  (with reads (atom []))
  (with response (atom 200))
  (with sent (atom []))
  (with filled (atom []))
  (with sign-in (atom {"ok" true}))
  (with value (atom "orchard-credential"))
  (with options {:db-path ":memory:" :approval-origin ORIGIN :clock #(deref @clock)
                 :mac-key (byte-array 32) :issue-handle! (constantly "s-1")
                 :policy (merge (into {} (map (fn [[site seconds]] [["call" site] (call-policy seconds)])) APPROVALS)
                                {["login" "orchard"] {:tier :lease :lease-seconds 30 :ref "fruit" :pin "https://fruit.example"}
                                 ["login" "grove"] {:tier :per-use :ref "fruit" :pin "https://fruit.example"}
                                 ["checkout" "grove"] {:tier :per-use :ref "fruit" :pin "https://fruit.example"}})
                 :vault (fn [ref fields]
                          (swap! @reads conj [ref (set fields)])
                          (zipmap fields (repeat @@value)))
                 :executor {:navigate! (fn [pin _] {:origin pin})
                            :guide! (fn [_ {:keys [op with]} read!]
                                      (when (= "fill" op) (swap! @filled conj (read! (keyword with))))
                                      @@sign-in)}})
  (with service (broker/open! (assoc @options :credentials (mapv :registration [@first-key @second-key]))))
  (after (.close @service))
  (redefs-around [http/send! (fn [{:keys [reject-key!]} _ key authorize! state]
                               (if (authorize!)
                                 (do (swap! @sent conj key)
                                     (swap! state assoc :sent? true)
                                     (when (= 401 @@response) (reject-key!))
                                     {:code @@response})
                                 {:error "call not authorized"}))])

  (it "returns a 401 once, and reads the replacement on the next send"
    (approve! @service @first-key (ask! @service "call" "short"))
    (should= {:code 200} (invoke! @service "short"))
    (reset! @value "newly-picked-credential")
    (reset! @response 401)
    (should= {:code 401} (invoke! @service "short"))
    (should= ["orchard-credential" "orchard-credential"] @@sent)
    (reset! @response 200)
    (should= {:code 200} (invoke! @service "short"))
    (should= "newly-picked-credential" (last @@sent)))

  (it "keeps a shared alias until the last lease expires, then requires a fresh read and approval"
    (approve! @service @first-key (ask! @service "call" "short"))
    (approve! @service @second-key (ask! @service "call" "long"))
    (invoke! @service "short")
    (swap! @clock #(.plusSeconds % 5))
    (should= "pending" (:status (invoke! @service "short")))
    (should= {:code 200} (invoke! @service "long"))
    (should= 1 (count @@reads))
    (swap! @clock #(.plusSeconds % 5))
    (should= "pending" (:status (invoke! @service "long")))
    (approve! @service @second-key (ask! @service "call" "long"))
    (invoke! @service "long")
    (should= 2 (count @@reads)))

  (it "drops on last-grant revocation, but keeps a value another grant can still use"
    (let [short (ask! @service "call" "short") long (ask! @service "call" "long")]
      (approve! @service @first-key short)
      (approve! @service @second-key long)
      (invoke! @service "short")
      (should (broker/revoke-grant! @service short))
      (invoke! @service "long")
      (should= 1 (count @@reads))
      (should (broker/revoke-grant! @service long))
      (approve! @service @first-key (ask! @service "call" "short"))
      (invoke! @service "short")
      (should= 2 (count @@reads))))

  (it "drops on operator passkey revocation and won't send without new approval"
    (with-open [service (broker/open! (assoc @options :enrollment {:code-hash (integrity/hash-edn "fixture")
                                                                  :expires Long/MAX_VALUE}))]
      (doseq [key [@first-key @second-key]] (store/enroll-key! (:conn service) (:registration key)))
      (approve! service @first-key (ask! service "call" "short"))
      (invoke! service "short")
      (should= {:ok true} (daemon/admin-reply service nil (json/write-json {:op "revoke-key" :id "fixture-first"})))
      (should= "pending" (:status (invoke! service "short")))
      (approve! service @second-key (ask! service "call" "short"))
      (invoke! service "short")
      (should= 2 (count @@reads))))

  (it "drops only the fields used by a sign-in that closes without handover"
    (approve! @service @first-key (ask! @service "call" "short"))
    (invoke! @service "short")
    (approve! @service @second-key (ask! @service "login" "orchard"))
    (guide! @service "fill" "password")
    (reset! @sign-in {"closed" true "error" "sign-in closed"})
    (guide! @service "look")
    (reset! @sign-in {"ok" true})
    (ask! @service "login" "orchard")
    (guide! @service "fill" "password")
    (invoke! @service "short")
    (should= [["fruit" #{:key}] ["fruit" #{:password}] ["fruit" #{:password}]] @@reads))

  (it "caches successful fills and returns no remembered value in the answer or audit"
    (approve! @service @first-key (ask! @service "login" "orchard"))
    (dotimes [_ 2] (should= {"ok" true} (guide! @service "fill" "password")))
    (should= ["orchard-credential" "orchard-credential"] @@filled)
    (should= [["fruit" #{:password}]] @@reads)
    (should-not-contain "orchard-credential" (pr-str (store/audit-events (:conn @service)))))

  (it "remembers non-code fills during a one-use terminal sign-in and drops them on finish"
    (ask! @service "login" "orchard")
    (should= "approved" (broker/approve-terminal! @service "req-1" (constantly true)))
    (guide! @service "fill" "password")
    (guide! @service "fill" "password")
    (reset! @value "135790")
    (guide! @service "fill" "one-time-code")
    (reset! @value "246810")
    (guide! @service "fill" "one-time-code")
    (should= ["orchard-credential" "orchard-credential" "135790" "246810"] @@filled)
    (reset! @sign-in {"session" {"cookies" [] "origins" []} "address" "https://fruit.example/"})
    (guide! @service "finish")
    (reset! @value "fresh-credential")
    (reset! @sign-in {"ok" true})
    (approve! @service @first-key (ask! @service "login" "orchard"))
    (guide! @service "fill" "password")
    (should= "fresh-credential" (last @@filled))
    (should= 4 (count @@reads)))

  (it "keeps a finished sign-in's value while its lease is still valid"
    (approve! @service @first-key (ask! @service "login" "orchard"))
    (guide! @service "fill" "password")
    (reset! @sign-in {"session" {"cookies" [] "origins" []} "address" "https://fruit.example/"})
    (guide! @service "finish")
    (reset! @sign-in {"ok" true})
    (ask! @service "login" "orchard")
    (guide! @service "fill" "password")
    (should= 1 (count @@reads)))

  (it "refuses an unclaimed sign-in approval at the five-minute request deadline"
    (let [login (ask! @service "login" "grove")
          challenge (get-in (json/read-json (broker/challenge-options @service login)) ["publicKey" "challenge"])
          proof (auth/assertion @first-key challenge ORIGIN)]
      (swap! @clock #(.plusSeconds % 300))
      (should= "refused" (broker/approve! @service login proof))))

  (it "lets checkout read until five minutes after late approval"
    (let [id (:id (broker/request! @service "checkout" {:site "grove" :max 1}))
          now @clock]
      (swap! now #(.plusSeconds % 270))
      (with-redefs [execution/run! (fn [read! _ _ _ _]
                                    (swap! now #(.plusSeconds % 299))
                                    (should= {:password "orchard-credential"} (read! "fruit" [:password]))
                                    (swap! now #(.plusSeconds % 1))
                                    (should-be-nil (read! "fruit" [:password]))
                                    {:status "approved" :result "checked out"})]
        (approve! @service @first-key id))))

  (context "a per-use sign-in approved at 4:30"
    (with login (ask! @service "login" "grove"))
    (before
      (let [id @login]
        (swap! @clock #(.plusSeconds % 270))
        (approve! @service @first-key id)))

    (it "remembers fills until five minutes after approval, not five minutes after the request"
      (swap! @clock #(.plusSeconds % 60))
      (should= {"ok" true} (guide! @service "fill" "password"))
      (swap! @clock #(.plusSeconds % 239))
      (should= {"ok" true} (guide! @service "fill" "password"))
      (should= ["orchard-credential" "orchard-credential"] @@filled)
      (should= [["fruit" #{:password}]] @@reads)
      (swap! @clock #(.plusSeconds % 1))
      (should= {:error "unknown session"} (guide! @service "fill" "password")))

    (it "still stops filling on revocation after the request deadline"
      (swap! @clock #(.plusSeconds % 60))
      (should= {"ok" true} (guide! @service "fill" "password"))
      (should (broker/revoke-grant! @service @login))
      (should= {:error "unknown session"} (guide! @service "fill" "password"))
      (should= ["orchard-credential"] @@filled))
    )

  (it "refuses another fill after revocation even if a second approval retains the same alias"
    (let [login (ask! @service "login" "orchard")]
      (approve! @service @first-key login)
      (approve! @service @second-key (ask! @service "call" "long"))
      (guide! @service "fill" "password")
      (should (broker/revoke-grant! @service login))
      (should= {:error "unknown session"} (guide! @service "fill" "password"))
      (should= ["orchard-credential"] @@filled)))
  )
