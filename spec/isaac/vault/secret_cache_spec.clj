(ns isaac.vault.secret-cache-spec
  (:require [isaac.vault.secret-cache :as sut]
            [speclj.core :refer :all])
  (:import (java.io Closeable)
           (java.util.concurrent CountDownLatch TimeUnit)))

(def HOUR 3600000)
(defn read! [cache ref fields reader]
  (:values (sut/read! cache ref fields (constantly 5000) reader)))

(describe "Broker secret memory"
  (with now (atom 0))
  (with alarms (atom {}))
  (with cache (sut/open #(deref @now)
                        (fn [delay fire!]
                          (let [token (Object.)]
                            (swap! @alarms assoc token [(+ @@now delay) fire!])
                            #(swap! @alarms dissoc token)))
                        (constantly nil)))
  (with reads (atom []))
  (with reader (fn [fields] (swap! @reads conj (set fields))
                 (zipmap fields (repeat (str "bibelot-" (count @@reads))))))
  (with advance! (fn [millis] (swap! @now + millis)
                   (doseq [[token [at fire!]] @@alarms :when (<= at @@now)]
                     (swap! @alarms dissoc token)
                     (fire!))))
  (before (doseq [ref ["fruit" "nuts"]] (sut/approved-until! @cache ref (* 2 HOUR))))
  (after (.close ^Closeable @cache))

  (it "remembers every reusable field independently and does not mix aliases"
    (let [fields #{:key :username :password :card-number :expiration :cvv}]
      (read! @cache "fruit" #{:password} @reader)
      (let [other-fields (disj fields :password)]
        (should= (zipmap other-fields (repeat "bibelot-2"))
                 (read! @cache "fruit" other-fields @reader)))
      (should= {:password "bibelot-1"} (read! @cache "fruit" #{:password} @reader))
      (should= {:password "bibelot-3"} (read! @cache "nuts" #{:password} @reader))
      (should= {:username "bibelot-2"} (read! @cache "fruit" #{:username} @reader))
      (should= [#{:password} (disj fields :password) #{:password}] @@reads)))

  (it "reads a code afresh even when a password in the same read is remembered"
    (let [fields #{:password :one-time-code}]
      (should= {:password "bibelot-1" :one-time-code "bibelot-1"} (read! @cache "fruit" fields @reader))
      (should= {:password "bibelot-1" :one-time-code "bibelot-2"} (read! @cache "fruit" fields @reader))
      (should= [fields #{:one-time-code}] @@reads)))

  (it "measures one hour from read completion, without extending it on use"
    (read! @cache "fruit" #{:key} (fn [fields] (swap! @now + 500) (@reader fields)))
    (swap! @now + (dec HOUR))
    (should= {:key "bibelot-1"} (read! @cache "fruit" #{:key} @reader))
    (swap! @now inc)
    (should= {:key "bibelot-2"} (read! @cache "fruit" #{:key} @reader)))

  (it "drops expired values on an alarm before anyone asks for them again"
    (read! @cache "fruit" #{:key} @reader)
    (should= 1 (sut/-remembered-count @cache))
    (@advance! HOUR)
    (should= 0 (sut/-remembered-count @cache)))

  (it "drops on the last approval's alarm without waiting for another read"
    (sut/approved-until! @cache "fruit" 1000)
    (read! @cache "fruit" #{:key} @reader)
    (sut/approved-until! @cache "fruit" 2000)
    (@advance! 1000)
    (should= 1 (sut/-remembered-count @cache))
    (@advance! 1000)
    (should= 0 (sut/-remembered-count @cache)))

  (it "does not resurrect a value when new approval follows expiry before the alarm runs"
    (sut/approved-until! @cache "fruit" 1000)
    (read! @cache "fruit" #{:key} @reader)
    (reset! @now 1000)
    (sut/approved-until! @cache "fruit" 2000)
    (should= {:key "bibelot-2"} (read! @cache "fruit" #{:key} @reader)))

  (it "does not cache a failure or fall back to an expired value"
    (read! @cache "fruit" #{:key} @reader)
    (@advance! HOUR)
    (should-throw Exception "unavailable" (read! @cache "fruit" #{:key} (fn [_] (throw (Exception. "unavailable")))))
    (should= 0 (sut/-remembered-count @cache))
    (should= {:key "bibelot-2"} (read! @cache "fruit" #{:key} @reader)))

  (it "shares one read for overlapping fields while unrelated fields can proceed"
    (let [started (CountDownLatch. 1) joined (CountDownLatch. 1) release (CountDownLatch. 1)
          first-read (future (read! @cache "fruit" #{:password}
                                    (fn [fields] (.countDown started) (.await release 5 TimeUnit/SECONDS) (@reader fields))))]
      (try
        (should (.await started 5 TimeUnit/SECONDS))
        (let [checks (atom 0)
              second-read (future (:values (sut/read! @cache "fruit" #{:password :username}
                                                     (fn [] (when (= 2 (swap! checks inc)) (.countDown joined)) 5000) @reader)))]
          (should (.await joined 5 TimeUnit/SECONDS))
          (.countDown release)
          (let [first-value (deref first-read 5000 nil) second-value (deref second-read 5000 nil)]
            (should= (:password first-value) (:password second-value))
            (should-not-be-nil (:username second-value))
            (should= #{#{:password} #{:username}} (set @@reads))
            (should= 2 (count @@reads))))
        (finally (.countDown release)))))

  (it "does not refill memory from a read already in flight when approval ends"
    (read! @cache "fruit" #{:key} (fn [fields]
                                    (sut/approved-until! @cache "fruit" nil)
                                    (sut/approved-until! @cache "fruit" (* 2 HOUR))
                                    (@reader fields)))
    (should= 0 (sut/-remembered-count @cache))
    (should= {:key "bibelot-2"} (read! @cache "fruit" #{:key} @reader)))

  (it "does not evict a newer read in response to an older use"
    (let [{:keys [tickets]} (sut/read! @cache "fruit" #{:key} (constantly 5000) @reader)]
      (sut/discard! @cache tickets)
      (should= {:key "bibelot-2"} (read! @cache "fruit" #{:key} @reader))
      (sut/discard! @cache tickets)
      (should= {:key "bibelot-2"} (read! @cache "fruit" #{:key} @reader))))

  (it "drops values, cancels alarms, and cannot remember more when stopped"
    (read! @cache "fruit" #{:key} @reader)
    (.close ^Closeable @cache)
    (should= 0 (sut/-remembered-count @cache))
    (should= {} @@alarms)
    (should-be-nil (read! @cache "fruit" #{:key} @reader))
    (should= [#{:key}] @@reads))
  )
