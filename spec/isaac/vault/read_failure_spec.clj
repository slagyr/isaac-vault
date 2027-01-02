(ns isaac.vault.read-failure-spec
  (:require [clojure.string :as str]
            [isaac.vault.api :as api]
            [isaac.vault.broker :as broker]
            [isaac.vault.browser :as browser]
            [isaac.vault.json :as json]
            [isaac.vault.onepassword :as onepassword]
            [isaac.vault.store :as store]
            [speclj.core :refer :all])
  (:import (java.io ByteArrayOutputStream PrintStream)
           (java.time Instant)))

(def NOW (Instant/parse "2026-12-29T12:00:00Z"))
(def PIN "https://orchard.example")
(def ANSWER "the vault could not read that value; try again")
(def MARKERS ["fake-auth-marker" "op://sample-vault/sample-item/field" "fake-value-marker"])
(def LEAKY-MESSAGE (str/join " " MARKERS))
(def REFS {"fruit" {:password (second MARKERS) :one-time-code "op://sample-vault/sample-item/code"}})

(defn- failure [field category]
  (ex-info LEAKY-MESSAGE {:failures {field category} :message LEAKY-MESSAGE}))

(defn- exchange-stub [sent]
  (fn [_ message]
    (swap! sent conj message)
    (case (:op message)
      "prepare" (if (= 1 (:on message))
                  {"ready" true "label" LEAKY-MESSAGE}
                  {"error" "target not found"})
      "fill" {"ok" true "label" "Code"})))

(defn- guided-executor [] {:guide! (deref #'browser/guide!)})

(defn- open! [action clock resolve! executor]
  (broker/open! {:db-path ":memory:" :approval-origin "https://approve.example"
                 :clock #(deref clock) :mac-key (byte-array 32) :issue-handle! (constantly "s-1")
                 :policy {[action "orchard"] {:tier :per-use :ref "fruit" :pin PIN}}
                 :vault (onepassword/vault REFS resolve!)
                 :executor (assoc executor :navigate! (fn [pin _] {:origin pin}))}))

(defn- approve! [service action]
  (broker/request! service action (cond-> {:site "orchard"} (= action "checkout") (assoc :max 10)))
  (broker/approve-terminal! service "req-1" (constantly true)))

(defn- fill! [service field on]
  (api/agent service (json/write-json {:op "fill" :id "s-1" :on on :with field})))

(defn- log-entries [text] (mapv json/read-json (str/split-lines text)))

(defn- expected-log [field attempt category]
  {"event" "onepassword/read-failed" "time" (str NOW) "request-id" "req-1"
   "field" field "attempt" attempt "category" category})

(describe "Diagnosing a vault read without disclosing its contents"
  (with clock (atom NOW))
  (with sent (atom []))
  (with stderr (ByteArrayOutputStream.))
  (around [example]
    (let [original System/err]
      (with-open [stream (PrintStream. @stderr true "UTF-8")]
        (try
          (System/setErr stream)
          (with-redefs-fn {#'browser/exchange! (exchange-stub @sent)} example)
          (finally (System/setErr original))))))

  (it "logs a failed attempt even when a newly resolved one-time code fills the field"
    (let [requests (atom [])
          reader (fn [fields _]
                   (swap! requests conj fields)
                   (if (= 1 (count @requests)) (throw (failure :one-time-code "timeout"))
                       {:one-time-code {:value "246810"}}))]
      (with-open [service (open! "login" @clock reader (guided-executor))]
        (approve! service "login")
        (should= {"ok" true} (fill! service "one-time-code" 1))
        (should= (repeat 2 {:one-time-code "op://sample-vault/sample-item/code?attribute=otp"}) @requests)
        (should= ["prepare" "fill"] (mapv :op @@sent))
        (should= ["246810"] (mapv :value (filter #(= "fill" (:op %)) @@sent)))
        (should= [(expected-log "one-time-code" 1 "timeout")] (log-entries (str @stderr))))))

  (it "logs each failure and sends no diagnostic or page label in the reply or audit"
    (with-open [service (open! "login" @clock (fn [_ _] (throw (failure :password LEAKY-MESSAGE))) (guided-executor))]
      (approve! service "login")
      (let [reply (fill! service "password" 1)
            events (store/audit-events (:conn service))]
        (should= {"error" ANSWER} reply)
        (should= ["prepare"] (mapv :op @@sent))
        (should= {:event :sign-in/fill :id "req-1" :site "orchard" :sign-in "s-1" :time (str NOW)}
                 (last events))
        (should= [(expected-log "password" 1 "other") (expected-log "password" 2 "other")]
                 (log-entries (str @stderr)))
        (doseq [marker MARKERS output [(str @stderr) (pr-str reply) (pr-str events)]]
          (should-not (str/includes? output marker))))))

  (it "does not spend a password fill on an unreadable value, or read on a bad target"
    (let [reads (atom 0)
          reader (fn [_ _] (if (= 1 (swap! reads inc)) (throw (failure :password "refused"))
                             {:password {:value "bibelot"}}))]
      (with-open [service (open! "login" @clock reader (guided-executor))]
        (approve! service "login")
        (should= {"error" "target not found"} (fill! service "password" 2))
        (should= 0 @reads)
        (should= {"error" ANSWER} (fill! service "password" 1))
        (dotimes [_ 3] (should= {"ok" true} (fill! service "password" 1)))
        (should= 2 @reads)
        (should= 3 (count (filter #(= "fill" (:op %)) @@sent)))
        (should= [(expected-log "password" 1 "refused")] (log-entries (str @stderr))))))

  (it "skips a retry when the pause would consume the remaining sign-in time"
    (let [reads (atom 0)
          reader (fn [_ _] (swap! reads inc) (throw (failure :password "network")))]
      (with-open [service (open! "login" @clock reader (guided-executor))]
        (approve! service "login")
        (reset! @clock (.plusMillis NOW 299999))
        (should= {"error" ANSWER} (fill! service "password" 1))
        (should= 1 @reads)
        (should= ["network"] (mapv #(get % "category") (log-entries (str @stderr)))))))

  (it "logs only the failing field for an unstaged checkout and keeps its diagnosis out of status and audit"
    (let [calls (atom 0)
          reader (fn [_ _] (swap! calls inc)
                   {:password {:category "not-found"} :one-time-code {:value "246810"}})
          executor {:perform! (fn [& _] (throw (AssertionError. "must not fill")))}]
      (with-open [service (open! "checkout" @clock reader executor)]
        (should= "approved" (approve! service "checkout"))
        (should= 1 @calls)
        (should= {:status "failed" :result ANSWER} (broker/status service "req-1"))
        (should= [(expected-log "password" 1 "not-found")] (log-entries (str @stderr)))
        (should= {:event :action/failed :id "req-1" :action "checkout" :site "orchard" :reason "execution-failed"
                  :time (str NOW)}
                 (last (store/audit-events (:conn service)))))))

  (it "retries a staged legacy read once and logs both failures"
    (let [reader (fn [_ _] (throw (failure :password "rate-limited")))
          executor {:staged? true :perform! (fn [_ _ read!] (read! #{:password}))}]
      (with-open [service (open! "login" @clock reader executor)]
        (should= "approved" (approve! service "login"))
        (should= {:status "failed" :result ANSWER} (broker/status service "req-1"))
        (should= [(expected-log "password" 1 "rate-limited") (expected-log "password" 2 "rate-limited")]
                 (log-entries (str @stderr)))))))
