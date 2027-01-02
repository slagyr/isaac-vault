(ns isaac.vault.features.local-address-helpers
  (:require [gherclj.core :as g]
            [isaac.vault.integrity :as integrity])
  (:import (java.io InputStream IOException)
           (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.nio.charset StandardCharsets)
           (java.time Duration)
           (java.util HexFormat)
           (java.util.concurrent Callable FutureTask TimeUnit)))

(defn allow! [pass]
  (g/assoc! :local-address {:port 0 :passes {"program" (.formatHex (HexFormat/of) (integrity/sha256 (integrity/utf8 pass)))}}))

(defn pieces! [label first later]
  (let [release (promise)]
    (g/assoc! :release-piece release)
    (swap! (g/get-in [:practice-apis label :behavior]) assoc :pieces [first later release])))

(defn send! [method target pass]
  (let [port (get-in (g/get :daemon) [:local-listener :port])
        client (HttpClient/newHttpClient)
        _ (g/assoc! :local-client client)
        request (-> (HttpRequest/newBuilder (URI. (str "http://127.0.0.1:" port target)))
                    (.timeout (Duration/ofSeconds 5)) (.header "Authorization" (str "Bearer " pass))
                    (.method method (HttpRequest$BodyPublishers/noBody)) .build)]
    ;; Wait only for the response head, so a pending approval exists before the next step opens the list.
    (g/assoc! :local-response (-> (.sendAsync client request (HttpResponse$BodyHandlers/ofInputStream))
                                  (.get 5 TimeUnit/SECONDS)))))

(defn- response! [] (g/get :local-response))

(defn- bounded! [read!]
  (let [task (FutureTask. ^Callable read!)]
    (Thread/startVirtualThread task)
    (try (.get task 5 TimeUnit/SECONDS)
         (finally (.cancel task true)))))

(defn first-piece [first]
  (let [in (.body (response!))]
    (g/should= first (bounded! #(String. (.readNBytes ^InputStream in (count (integrity/utf8 first))) StandardCharsets/UTF_8)))
    (g/assoc! :first-piece first)))

(defn- finish! []
  (or (g/get :finished-local)
      (let [response (response!)
            in (.body response)
            _ (when-let [release (g/get :release-piece)] (deliver release true))
            result {"code" (str (.statusCode response))
                    "body" (str (g/get :first-piece) (bounded! #(String. (.readAllBytes ^InputStream in)
                                                                       StandardCharsets/UTF_8)))}]
        (g/assoc! :finished-local result)
        result)))

(defn finished [{:keys [headers rows]}]
  (let [answer (finish!)]
    (doseq [[field expected] (cons headers rows)] (g/should= expected (get answer field)))))

(defn cut-off [first]
  (g/should= first (g/get :first-piece))
  (let [in (.body (response!))]
    (g/should= :cut (bounded! #(try (.read ^InputStream in) (catch IOException _ :cut))))))

(defn does-not-contain [value]
  (g/should-not (.contains ^String (get (finish!) "body") value)))

(defn clean! []
  (when-let [release (g/get :release-piece)] (deliver release true))
  (when-let [client (g/get :local-client)] (.shutdownNow ^HttpClient client)))
