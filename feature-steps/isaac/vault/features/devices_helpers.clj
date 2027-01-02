(ns isaac.vault.features.devices-helpers
  (:require [gherclj.core :as g]
            [isaac.vault.authenticator :as auth]
            [isaac.vault.features.helpers :as helpers]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store]))

(defn- post! [path body]
  (json/read-json (last (helpers/client-call (g/get :origin) "POST" path (json/write-json body)))))

(defn- challenge! [intent]
  (get-in (post! "/devices/options" intent) ["publicKey" "challenge"]))

(defn- confirm! [intent challenge proof]
  (let [result (post! "/devices/confirm" (assoc intent :challenge challenge :proof (json/read-json proof)))]
    (g/assoc! :client (get result "status"))
    result))

(defn- confirm-as! [purpose actor label]
  (let [intent {:purpose purpose :label label}]
    (if-let [challenge (challenge! intent)]
      (confirm! intent challenge (auth/assertion (g/get-in [:keys actor]) challenge (g/get :origin)))
      (g/assoc! :client "refused"))))

(defn let-in! [actor label]
  (if-let [code (get (confirm-as! "add" actor label) "code")]
    (g/assoc-in! [:device-codes label] code)
    (throw (ex-info "The registered device did not get a code" {}))))

(defn register-with-code-for! [label owner]
  (g/assoc! :client (helpers/register-device! label (g/get-in [:device-codes owner]) nil)))

(defn register! [label] (register-with-code-for! label label))

(defn registered! [label]
  (register! label)
  (when-not (= "registered" (g/get :client)) (throw (ex-info "Expected fixture device to register" {}))))

(defn no-passkey! [label]
  (let [intent {:purpose "add" :label label}]
    (g/assoc! :client (get (post! "/devices/confirm" (assoc intent :challenge (challenge! intent))) "status"))))

(defn crossed-answer! [actor id label]
  (let [intent {:purpose "add" :label label}]
    (confirm! intent (challenge! intent) (helpers/test-proof actor id {}))))

(defn remove! [actor label]
  (confirm-as! "remove" actor label))
