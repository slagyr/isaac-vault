(ns isaac.vault.view
  "The vault's pages as pure functions of plain data. Everything written through `render` is escaped."
  (:require [clojure.string :as str]
            [isaac.vault.length :as length]))

(def ^:private VOID #{:input :meta :link})
(def ^:private SHAPE #{:path :circle :rect})

(defn- escape [s]
  (str/escape (str s) {\< "&lt;" \> "&gt;" \& "&amp;" \" "&quot;" \' "&#39;"}))

(defn render [node]
  (cond
    (nil? node) ""
    (and (vector? node) (keyword? (first node)))
    (let [[tag & more] node
          [attrs children] (if (map? (first more)) [(first more) (rest more)] [{} more])]
      (str "<" (name tag)
           (apply str (for [[k v] attrs :when (not (or (nil? v) (false? v)))]
                        (if (true? v) (str " " (name k)) (str " " (name k) "=\"" (escape v) "\""))))
           (cond
             (SHAPE tag) "/>" ; an SVG shape left open would swallow the next one
             (VOID tag) ">"
             :else (str ">" (apply str (map render children)) "</" (name tag) ">"))))
    (sequential? node) (apply str (map render node))
    :else (escape node)))

;; ---- icons: 24 px line drawings -------------------------------------------------------------

(def ^:private SHAPES
  {:login    [[:path {:d "M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"}] [:path {:d "M4 12h11M11 8l4 4-4 4"}]]
   :call     [[:path {:d "M4 8h13M13 4l4 4-4 4M20 16H7M11 12l-4 4 4 4"}]]
   :waiting  [[:circle {:cx 12 :cy 12 :r 8}] [:path {:d "M12 7.5V12l3 2"}]]
   :approved [[:circle {:cx 8 :cy 12 :r 4}] [:path {:d "M12 12h9M18 12v4M15 12v3"}]]
   :activity [[:path {:d "M5 6h14M5 12h14M5 18h9"}]]
   :devices  [[:rect {:x 3 :y 5 :width 12 :height 10 :rx 1.5}] [:path {:d "M2 19h11"}] [:rect {:x 16 :y 9 :width 6 :height 11 :rx 1.5}]]
   :phone    [[:rect {:x 7 :y 3 :width 10 :height 18 :rx 2}] [:path {:d "M11 18h2"}]]
   :mac      [[:rect {:x 4 :y 5 :width 16 :height 11 :rx 1.5}] [:path {:d "M2 19h20"}]]
   :check    [[:path {:d "M5 12.5l4.5 4.5L19 7.5"}]]
   :cross    [[:path {:d "M6 6l12 12M18 6L6 18"}]]
   :alert    [[:path {:d "M12 4l9 16H3z"}] [:path {:d "M12 10v4M12 17v.5"}]]
   :back     [[:path {:d "M15 5l-7 7 7 7"}]]})

(defn icon [k]
  (into [:svg {:class "icon" :viewBox "0 0 24 24" :aria-hidden "true" :focusable "false"}] (SHAPES k)))

;; ---- frame ----------------------------------------------------------------------------------

(def TABS [[:waiting "/" "Waiting"] [:approved "/approved" "Approved"]
           [:activity "/activity" "Activity"] [:devices "/devices" "Devices"]])

(defn- tabs [current waiting items]
  [:nav {:class "tabs" :aria-label "Vault"}
   (for [[k href label] items]
     [:a {:href href :aria-current (when (= k current) "page")}
      [:span {:class "tab-icon"} (icon k)
       (when (and (= k :waiting) (pos? waiting)) [:span {:class "count"} waiting])]
      label])])

(defn document [{:keys [vault tab title waiting product? script] :as page} & body]
  (str "<!doctype html>"
       (render
         [:html {:lang "en"}
          [:head
           [:meta {:charset "utf-8"}]
           [:meta {:name "viewport" :content "width=device-width, initial-scale=1, viewport-fit=cover"}]
           [:meta {:name "color-scheme" :content "light dark"}]
           [:title (str title " · " vault " vault")]
           [:link {:rel "stylesheet" :href "/vault.css"}]]
          [:body
           [:header {:class "top"} [:a {:class "brand" :href "/"} [:span {:class "mark"} (icon :approved)] (str vault " vault")]
            (tabs tab (or waiting 0) (get page :tabs TABS))]
           [:main body]
           (when-let [src (or script (when product? "/approval.js"))] [:script {:src src :defer true}])]])))

;; ---- parts ----------------------------------------------------------------------------------

(def ^:private KIND {"login" "Sign in" "call" "Use a key" "checkout" "Check out"})

(defn- tag-head [{:keys [action site detail]}]
  [:div {:class "tag-head"}
   [:span {:class "kind"} (icon (if (= "checkout" action) :call (keyword action)))]
   [:div [:p {:class "site"} site] [:p {:class "detail"} (or detail (KIND action))]]])

(def LENGTHS (mapv #(subvec % 0 2) length/OPTIONS))

(defn- lengths [{:keys [length longest choices]}]
  (let [choices (or choices (take (inc (.indexOf ^java.util.List (mapv first LENGTHS) longest)) LENGTHS))]
    [:fieldset {:class "lengths"}
     [:legend "For how long?"]
     [:div {:class "choices"}
      (for [[value label] choices]
        [:label [:input {:type "radio" :name "length" :value value :checked (= value length)}] [:span label]])]]))

(defn- facts [rows]
  [:dl {:class "facts"} (for [[term value] rows :when value] [:div [:dt term] [:dd value]])])

(defn- empty-state [k text]
  [:div {:class "empty"} [:span {:class "hook"} (icon k)] [:p text]])

;; ---- pages ----------------------------------------------------------------------------------

(defn waiting-page [{:keys [requests] :as page}]
  (document (assoc page :tab :waiting :title "Waiting" :waiting (count requests))
    [:h1 "Waiting"]
    [:div {:data-empty-waiting true :hidden (boolean (seq requests))} (empty-state :check "No requests are waiting")]
    (when (seq requests)
      [:ul {:class "tags"}
       (for [{:keys [id left asked by length length-label age remaining summary reported?] :as r} requests]
         [:li [:a {:class "tag open" :href (str "/approval/" id) :data-waiting remaining}
               (tag-head r)
               (when summary [:p {:class "sr-only"} summary])
               [:p {:class "asked"} [:span {:data-ask-by (when age by) :data-age age} (str by " asked " asked)]
                (when reported? [:span {:class "sr-only"} " · as reported by Isaac"])]
               [:p {:class "terms"} [:span (or length-label (get (into {} LENGTHS) length))]
                [:span {:class "left"} (icon :waiting) [:span {:data-left remaining} (str left " left")]]]]])])))

(def NOTICE
  {:cancelled [:alert "The passkey prompt did not finish."]
   :expired   [:waiting "Too late. The agent has to ask again."]
   :answered  [:check "This request was already answered elsewhere."]
   :denied    [:cross "Request denied."]})

(defn request-page [{:keys [request state waiting next-id product?] :as page}]
  (let [{:keys [id address may left remaining age until asked by summary]} request
        open? (contains? #{:open :cancelled :busy} state)]
    (document (assoc page :tab :waiting :title "Request")
      [:a {:class "back" :href "/"} (icon :back) "Waiting"]
      [:form {:class (str "tag request " (name state)) :method "post" :aria-label summary
               :data-request (when (and product? open?) id)}
       (tag-head request)
       (if (= :approved state)
         [:div {:class "done" :role "status"} [:span {:class "seal"} (icon :check)] [:p {:class "big"} "Approved"] [:p until]]
         [:div
          (facts [["Asked by" by]
                  ["When" [:span [:span {:data-age (when open? age)} asked]
                           (when open? [:span ", " [:span {:data-left remaining} (str left " left")]])]]
                  ["Goes to" address] ["May" may]])
          (when open? (lengths request))])
       (when-let [[k text] (NOTICE state)] [:p {:class (str "notice " (name state)) :role "status"} (icon k) text])
       (when open?
         [:div {:class "actions" :data-request-actions product?}
          [:button {:id "approve" :type (if product? "button" "submit") :class "approve" :disabled (= :busy state)}
           (icon :approved) (if (= :busy state) "Waiting for your passkey…" "Approve")]
          [:button {:id "deny" :type "button" :class "deny" :disabled (= :busy state)} "Deny"]])
       (when product? [:p {:class "notice" :id "status" :role "status"}])
       (when-not open?
         [:div {:class "actions one"}
          (if (pos? (or waiting 0))
            [:a {:class "button" :href (if next-id (str "/approval/" next-id) "/")} (str "Next (" waiting ")")]
            [:a {:class "button quiet" :href (if (= :approved state) "/approved" "/")} (if (= :approved state) "See approvals" "Done")])])])))

(defn approved-page [{:keys [approvals ending product?] :as page}]
  (document (assoc page :tab :approved :title "Approved")
    [:h1 "Approved"]
    (when product? [:p {:id "status" :class "notice" :role "status"}])
    (if (empty? approvals)
      (empty-state :approved "No agent can use anything")
      [:ul {:class "tags"}
       (for [{:keys [id ends days of used remaining prefix] :as a} approvals]
         [:li {:class "tag" :data-approval (when product? id) }
          [:div {:class "row"} (tag-head a)
           [:button {:type "button" :class "deny small" :data-end true :hidden (= id ending)
                     :aria-label (str "End approval for " (:site a)) :aria-expanded (str (= id ending))
                     :aria-controls (str "end-" id)} "End"]]
          [:div {:class "life"}
           (if days [:progress {:max of :value days :aria-label "Time left"}] [:span {:class "forever" :aria-hidden "true"}])
           [:p [:span {:data-left remaining :data-prefix prefix} ends] [:span {:class "used"} used]]]
          [:div {:id (str "end-" id) :class "confirm" :role "group" :aria-label "End this approval?" :hidden (not= id ending)}
           [:button {:type "button" :class "end" :data-confirm true} "End it"]
           [:button {:type "button" :class "deny" :data-keep true} "Keep"]]])])))

(defn activity-page [{:keys [days more?] :as page}]
  (document (assoc page :tab :activity :title "Activity" :product? false)
    [:h1 "Activity"]
    (when more? [:p {:class "notice"} "Showing the latest 200 lines. There is more activity in the last seven days."])
    (if (empty? days)
      (empty-state :activity "Nothing has happened in the last seven days")
      (for [[day rows] days]
        [:section [:h2 day]
         [:ol {:class "log"}
          (for [{:keys [kind what site time by detail times]} rows]
            [:li {:class (name kind)} [:span {:class "dot"} (icon (case kind :ok :check :no :cross :use :call :login :login))]
             [:p [:b what] (when site [" " site])
              (when (or by detail times)
                [:span {:class "by"} (str/join " · " (remove nil? [detail by (when times (str times " times"))]))])]
             [:time time]])]]))))

(defn devices-page [{:keys [devices product?] :as page}]
  (document (assoc page :tab :devices :title "Devices" :script (when product? "/devices.js"))
    [:h1 "Devices"]
    (when (empty? devices) (empty-state :devices "No devices are registered"))
    [:ul {:class "tags"}
     (for [{:keys [label kind added used this? approvals]} devices]
       [:li {:class "tag device" :data-device (when product? label)}
        [:div {:class "row"}
         [:div {:class "tag-head"} [:span {:class "kind"} (icon kind)]
          [:div [:p {:class "site"} label]
           (when-let [detail (if this? "This device" added)] [:p {:class "detail"} detail])
           (when used [:p {:class "detail"} used])]]
         (when (< 1 (count devices))
           [:button {:type "button" :class "deny small" :data-remove (when product? true)
                     :aria-label (str "Remove " label) :aria-expanded (when product? "false")
                     :aria-controls (when product? (str "remove-" label))} "Remove"])]
        (when (and product? (< 1 (count devices)))
          [:div {:id (str "remove-" label) :class "device-confirm" :data-removal true :hidden true
                 :role "group" :aria-label (str "Confirm removal of " label)}
           [:p {:data-warning true :aria-live "polite"}
            (str "Removing this device ends " approvals (if (= 1 approvals) " approval" " approvals") ".")]
           [:div {:class "confirm"}
            [:button {:type "button" :class "end" :data-confirm-remove true} "Confirm with passkey"]
            [:button {:type "button" :class "deny" :data-keep-device true} "Keep"]]])])]
    (when product? [:p {:id "status" :class "notice" :role "status"}])
    (cond
      (not product?) [:a {:class "button add" :href "/enroll"} "Add a device"]
      (<= 1 (count devices) 9)
      [:section
       [:h2 "Add a device"]
       [:form {:id "add-device" :class "tag request" :method "post" :autocomplete "off"}
        [:div {:class "facts"}
         [:label "Device name " [:input {:id "device-name" :type "text" :required true :maxlength 64
                                         :pattern "[A-Za-z0-9_\\-]+"}]]]
        [:button {:type "submit" :class "approve"} "Confirm with passkey"]]
       [:div {:id "device-code" :class "tag transfer" :hidden true}
        [:p "On the new device, open " [:a {:href "/enroll"} "this vault’s registration page (/enroll)"]
         " and enter this one-time code within five minutes:"]
        [:p [:code {:id "registration-code"}]]]]
      (<= 10 (count devices)) [:p {:class "notice"} "Ten devices are registered. Remove one before adding another."])))
