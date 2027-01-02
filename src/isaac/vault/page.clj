(ns isaac.vault.page
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [isaac.vault.activity :as activity]
            [isaac.vault.broker :as broker]
            [isaac.vault.json :as json]
            [isaac.vault.length :as length]
            [isaac.vault.request :as request]
            [isaac.vault.view :as view])
  (:import (java.net URI)
           (java.time Instant ZoneId)
           (java.time.format DateTimeFormatter)
           (java.util Locale)))

(def HEADERS {"Cache-Control" "no-store" "X-Content-Type-Options" "nosniff"
              "Content-Security-Policy" "default-src 'self'; frame-ancestors 'none'"
              "Referrer-Policy" "no-referrer"})

(defn approval-route? [path]
  (or (#{"/" "/activity" "/approved" "/devices" "/vault.css" "/approval.js" "/devices.js"} path) (str/starts-with? path "/approval/")))

(defn- resource [name] (slurp (io/resource (str "isaac/vault/" name)) :encoding "UTF-8"))
(defn- reply [type body] [200 (assoc HEADERS "Content-Type" (str type "; charset=utf-8")) body])
(defn- html [body] (reply "text/html" body))

(defn- brief [milliseconds]
  (let [seconds (quot (max 0 milliseconds) 1000)]
    (cond (>= seconds 86400) (let [n (quot seconds 86400)] (str n (if (= 1 n) " day" " days")))
          (>= seconds 3600) (str (quot seconds 3600) " hr")
          (>= seconds 60) (str (quot seconds 60) " min")
          :else (str seconds " sec"))))

(defn- may-do [action params policy]
  (case action
    "login" "Sign in"
    "checkout" (str "At most $" (:max params))
    "call" (if-let [rules (:allowed-calls policy)]
             (let [more (- (count rules) 5)]
               [:ul {:class "call-rules" :role "list"}
                (for [[method path] (take 5 rules)] [:li (str method " " path)])
                (when (pos? more) [:li (str "and " more " more")])])
             "Make API calls")))

(defn- request-data
  [now {:keys [id action params policy expires created-at requested-length crew] :as row}]
  (let [default (length/default-option policy)
        age (- now created-at)
        remaining (- expires now)
        label #(length/label policy %)
        choices (keep (fn [[id text]] (when (length/allowed? policy id) [id text])) length/OPTIONS)]
    {:id id :action action :site (:site params) :summary (request/summary row)
     :address (.getAuthority (URI. (:pin policy))) :may (may-do action params policy)
     :left (brief remaining) :remaining remaining :age age :asked (if (< age 60000) "just now" (str (brief age) " ago"))
     :by (request/asker row) :reported? (some? crew)
     :length (or requested-length default) :length-label (label (or requested-length default))
     :choices (cond-> (vec choices) (= "policy" default) (conj [default (label default)]))
     :until (case (:tier (length/effective-policy policy (:length row)))
              :per-use "This once" :standing "Until you end it" :lease (str "For " (label (or (:length row) default))))}))

(defn- request-state [{:keys [status approved?]}]
  (cond approved? :approved
        (= status "pending") :open
        (= status "denied") :denied
        (= status "expired") :expired
        :else :answered))

(defn- page-options [broker]
  {:vault (get broker :name broker/DEFAULT_NAME) :product? true})

(defn- approval-page [broker id]
  (when-let [row (broker/request-row broker id)]
    (let [state (request-state row)
          waiting (broker/waiting-rows broker)]
      (html (view/request-page (merge (page-options broker)
                                      {:request (request-data (broker/page-now broker) row) :state state
                                       :waiting (count waiting) :next-id (:id (first waiting))}))))))

(defn- approved-data [now {:keys [expires-at granted-at tier uses] :as row}]
  (let [remaining (- expires-at now)]
    (cond-> (assoc (select-keys row [:id :action :site]) :used (str uses " today"))
      (= Long/MAX_VALUE expires-at) (assoc :ends "Until you end it")
      (not= Long/MAX_VALUE expires-at)
      (assoc :remaining remaining :ends (if (= :per-use tier) (str "Once · " (brief remaining) " left")
                                                                     (str (brief remaining) " left"))
             :prefix (when (= :per-use tier) "Once · ") :days remaining :of (max remaining (- expires-at granted-at))))))

(defn- activity-page [broker]
  (let [now (Instant/ofEpochMilli (broker/page-now broker))
        activity (activity/recent (:conn broker) now (ZoneId/systemDefault))]
    (html (view/activity-page (merge (page-options broker) activity {:waiting (count (broker/waiting-rows broker))})))))

(def DEVICE_DATE (DateTimeFormatter/ofPattern "MMM d, uuuu" Locale/ENGLISH))

(defn- device-page [broker origin]
  (let [format-date (fn [ms] (.format DEVICE_DATE (.atZone (Instant/ofEpochMilli ms) (ZoneId/systemDefault))))
        devices (for [{:keys [label added_at approved_at approvals]} (broker/devices broker)]
                  {:label label :kind :devices :approvals approvals
                   :added (when added_at (str "Added " (format-date added_at)))
                   :used (if approved_at (str "Last approved " (format-date approved_at)) "Not used yet")})]
    (html (view/devices-page (assoc (page-options broker) :devices devices :enrollment-address (str origin "/enroll")
                                  :waiting (count (broker/waiting-rows broker)))))))

(defn response [broker origin method path hosts origins]
  (let [allowed? (and (= "GET" method) (= [(.getAuthority (URI. origin))] (vec hosts))
                      (or (empty? origins) (= [origin] (vec origins))))]
    (or (when allowed?
          (case path
            "/" (let [now (broker/page-now broker)]
                  (html (view/waiting-page (assoc (page-options broker) :requests (mapv #(request-data now %) (broker/waiting-rows broker))))))
            "/approved" (let [now (broker/page-now broker)]
                          (html (view/approved-page (assoc (page-options broker) :waiting (count (broker/waiting-rows broker))
                                                          :approvals (mapv #(approved-data now %) (broker/approved broker))))))
            "/activity" (activity-page broker)
            "/devices" (device-page broker origin)
            "/devices.js" (reply "text/javascript" (resource "devices.js"))
            "/vault.css" (reply "text/css" (resource "vault.css"))
            "/approval.js" (reply "text/javascript" (resource "approval.js"))
            (let [[_ id state] (re-matches #"/approval/(req-[1-9][0-9]{0,18})(/state)?" path)]
              (when id
                (if state
                  (when-let [row (broker/request-row broker id)]
                    (reply "application/json" (json/write-json {:state (name (request-state row))})))
                  (approval-page broker id))))))
        [404 (assoc HEADERS "Content-Type" "text/plain; charset=utf-8") "not found"])))

(defn enrollment [broker]
  (view/document (assoc (page-options broker) :title "Register a passkey" :script "/enroll.js")
    [:h1 "Register a passkey"]
    [:form {:id "enroll" :class "tag request" :method "post" :autocomplete "off"}
     [:div {:class "facts"}
      [:label "Registration code "
       [:input {:id "code" :type "text" :required true :maxlength 128
                :autocorrect "off" :autocapitalize "none" :spellcheck "false"}]]
      [:div {:id "name-field" :hidden true}
       [:label "Device name "
        [:input {:id "label" :disabled true :maxlength 64 :pattern "[A-Za-z0-9_\\-]+"
                 :aria-describedby "name-hint"}]]
       [:p {:id "name-hint"} "The code from the terminal doesn’t include a device name."]]]
     [:button {:type "submit" :class "approve"} "Continue"]]
    [:p {:id "status" :role "status"}]))
