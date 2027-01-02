(ns isaac.vault.features.browser-helpers
  (:require [clojure.string :as str]
            [gherclj.core :as g]
            [isaac.vault.browser :as browser]
            [isaac.vault.features.browser-fixture :as fixture]
            [isaac.vault.features.helpers :as helpers])
  (:import (java.nio.file Files LinkOption)))

(defn practice-sites! [{:keys [headers rows]}]
  (g/update! :practice-sites (fnil merge {})
             (into {} (map (fn [row]
                             (let [{:keys [origin] :as site} (zipmap (map keyword headers) row)]
                               [origin (dissoc site :origin)]))) rows)))

(defn real-browser! [] (g/assoc! :real-browser? true))
(defn redirect! [origin target] (g/assoc-in! [:practice-sites origin :redirect] target))
(defn embed! [origin target] (g/assoc-in! [:practice-sites origin :embed] target))
(defn extra-cookie! [origin target] (g/assoc-in! [:practice-sites origin :extra-cookie] target))
(defn pages! [origin] (g/assoc-in! [:practice-sites origin :pages] true))
(defn one-page! [origin label value]
  (g/assoc-in! [:practice-sites origin :onePage] {:boxes [{:label label :value value}]}))

(defn work! [id {:keys [headers rows]}]
  (doseq [row rows
          :let [{:strs [do on with]} (zipmap headers row)]]
    (helpers/agent-call! (cond-> {:op do :id id}
                           (not-empty on) (assoc :on (or (parse-long on) on))
                           (= do "fill") (assoc :with with)
                           (= do "type") (assoc :with with)))))

(defn fields [{:keys [headers rows]}]
  (let [fields (get-in (g/get :agent) [:page "fields"])]
    (doseq [row rows
            :let [{:strs [field value]} (zipmap headers row)]]
      (g/should= [value] (mapv #(get % "value") (filter #(= field (get % "label")) fields))))))

(defn signed-in! [url username]
  (let [session (g/get-in [:agent :session])]
    (g/should (map? session))
    (g/should= username (get (browser/-fixture-call! (fixture/fixture (g/get :working))
                                                    {:op "inspect-session" :session session :url url
                                                     :fixture {:sites (g/get :practice-sites)}})
                             "username"))))

(defn sign-ins [origin n]
  (let [file (fixture/sign-ins-file)
        received (when (Files/exists file (make-array LinkOption 0)) (str/split-lines (Files/readString file)))]
    (g/should= n (count (filter #{origin} received)))))

(defn cookie-domain [domain]
  (let [session (g/get-in [:agent :session])]
    (g/should= #{domain} (set (map #(get % "domain") (get session "cookies"))))
    (g/should= [(str "https://" domain)] (mapv #(get % "origin") (get session "origins")))))
