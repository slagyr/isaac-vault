(ns isaac.vault.features.call-helpers
  (:require [gherclj.core :as g]
            [isaac.vault.features.helpers :as helpers]
            [isaac.vault.https-fixture :as https]
            [isaac.vault.integrity :as integrity]))

(defn- send-pieces! [exchange [first later release]]
  (.sendResponseHeaders exchange 200 0)
  (with-open [out (.getResponseBody exchange)]
    (.write out (integrity/utf8 first))
    (.flush out)
    (when (deref release 10000 nil) (.write out (integrity/utf8 later)))))

(defn- start-api! [label settings]
  (let [requests (atom 0)
        behavior (atom {:key (:key settings)})
        service (https/start!
                  (fn [exchange]
                    (swap! requests inc)
                    (let [{:keys [key redirect echo? pieces]} @behavior
                          value (.getFirst (.getRequestHeaders exchange) (:header settings))]
                      (cond
                        (not= key value) (https/send! exchange 401 {} "unauthorized")
                        redirect (https/send! exchange 302 {"Location" redirect} "moved")
                        pieces (send-pieces! exchange pieces)
                        echo? (https/send! exchange 200 {"Content-Type" "text/plain"} value)
                        :else (https/send! exchange 200 {"Content-Type" "application/json"}
                                           (if (= "{\"status\":\"done\"}" (slurp (.getRequestBody exchange)))
                                             "{\"id\":7,\"status\":\"done\"}" "{}"))))))]
    (g/assoc-in! [:practice-apis label] (assoc service :requests requests :behavior behavior))
    service))

(defn practice-apis! [{:keys [rows]}]
  (doseq [[label header key] rows]
    (let [{:keys [origin]} (start-api! label {:header header :key key})]
      (doseq [[[action site] policy] (g/get :policy) :when (= ["call" label] [action (:pin policy)])]
        (g/assoc-in! [:policy [action site]] (assoc policy :pin origin :header header)))))
  (g/assoc! :call-transport {:ssl (https/trust)}))

(defn allow! [site {:keys [rows]}]
  (g/assoc-in! [:policy ["call" site] :allowed-calls] rows))

(defn redirect! [from to]
  (let [target (start-api! to {:header "x-api-key" :key "not-used"})]
    (swap! (g/get-in [:practice-apis from :behavior]) assoc :redirect (str (:origin target) "/other"))))

(defn echo! [label] (swap! (g/get-in [:practice-apis label :behavior]) assoc :echo? true))

(defn call! [site {:keys [headers rows]}]
  (helpers/agent-call! (merge {:op "call" :site site} (zipmap (map keyword headers) (first rows)))))

(defn received [label n]
  (g/should= n @(g/get-in [:practice-apis label :requests])))

(defn read-count [n ref]
  (g/should= (parse-long n) (get @(g/get :reader-counts) ref 0)))

(defn replace-key! [ref key]
  (let [label (g/get-in [:vault ref :origin])]
    (swap! (g/get :reader-values) assoc-in [ref :key] key)
    (swap! (g/get-in [:practice-apis label :behavior]) assoc :key key)))

(defn clean! []
  (doseq [{:keys [service]} (vals (g/get :practice-apis))]
    (.close ^java.io.Closeable service)))
