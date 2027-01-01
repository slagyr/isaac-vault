(ns isaac.vault.view
  "The vault's pages as pure functions of plain data. Everything written through `render` is escaped."
  (:require [clojure.string :as str]))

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

(defn- tabs [current waiting]
  [:nav {:class "tabs" :aria-label "Vault"}
   (for [[k href label] TABS]
     [:a {:href href :aria-current (when (= k current) "page")}
      [:span {:class "tab-icon"} (icon k)
       (when (and (= k :waiting) (pos? waiting)) [:span {:class "count"} waiting])]
      label])])

(defn document [{:keys [vault tab title waiting]} & body]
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
            (tabs tab (or waiting 0))]
           [:main body]]])))

;; ---- parts ----------------------------------------------------------------------------------

(def ^:private KIND {"login" "Sign in" "call" "Use a key"})

(defn- tag-head [{:keys [action site detail]}]
  [:div {:class "tag-head"}
   [:span {:class "kind"} (icon (keyword action))]
   [:div [:p {:class "site"} site] [:p {:class "detail"} (or detail (KIND action))]]])

(def LENGTHS [["once" "Once"] ["day" "1 day"] ["month" "30 days"] ["year" "1 year"] ["standing" "Until I end it"]])

(defn- lengths [{:keys [length longest]}]
  (let [allowed (inc (.indexOf ^java.util.List (mapv first LENGTHS) longest))]
    [:fieldset {:class "lengths"}
     [:legend "For how long?"]
     [:div {:class "choices"}
      (for [[value label] (take allowed LENGTHS)]
        [:label [:input {:type "radio" :name "length" :value value :checked (= value length)}] [:span label]])]]))

(defn- facts [rows]
  [:dl {:class "facts"} (for [[term value] rows :when value] [:div [:dt term] [:dd value]])])

(defn- empty-state [k text]
  [:div {:class "empty"} [:span {:class "hook"} (icon k)] [:p text]])

;; ---- pages ----------------------------------------------------------------------------------

(defn waiting-page [{:keys [vault requests]}]
  (document {:vault vault :tab :waiting :title "Waiting" :waiting (count requests)}
    [:h1 "Waiting"]
    (if (empty? requests)
      (empty-state :check "Nothing needs you")
      [:ul {:class "tags"}
       (for [{:keys [id left asked by isaac length] :as r} requests]
         [:li [:a {:class "tag open" :href (str "/approval/" id)}
               (tag-head r)
               [:p {:class "asked"} by " on " isaac " asked " asked]
               [:p {:class "terms"} [:span (get (into {} LENGTHS) length)]
                [:span {:class "left"} (icon :waiting) left " left"]]]])])))

(def ^:private NOTICE
  {:cancelled [:alert "Passkey cancelled. Nothing was approved."]
   :expired   [:waiting "Too late. The agent has to ask again."]
   :denied    [:cross "Denied"]})

(defn request-page [{:keys [vault request state waiting]}]
  (let [{:keys [address may left until asked by isaac]} request
        open? (contains? #{:open :cancelled :busy} state)]
    (document {:vault vault :tab :waiting :title "Request" :waiting waiting}
      [:a {:class "back" :href "/"} (icon :back) "Waiting"]
      [:form {:class (str "tag request " (name state)) :method "post"}
       (tag-head request)
       (if (= :approved state)
         [:div {:class "done" :role "status"} [:span {:class "seal"} (icon :check)] [:p {:class "big"} "Approved"] [:p until]]
         [:div
          (facts [["Asked by" (str by " on " isaac)] ["When" (if open? (str asked ", " left " left") asked)] ["Goes to" address] ["May" may]])
          (when open? (lengths request))])
       (when-let [[k text] (NOTICE state)] [:p {:class (str "notice " (name state)) :role "status"} (icon k) text])
       (when open?
         [:div {:class "actions"}
          [:button {:type "submit" :class "approve" :disabled (= :busy state)} (icon :approved) (if (= :busy state) "Waiting for your passkey…" "Approve")]
          [:button {:type "button" :class "deny" :disabled (= :busy state)} "Deny"]])
       (when-not open?
         [:div {:class "actions one"}
          (if (pos? (or waiting 0))
            [:a {:class "button" :href "/"} (str "Next (" waiting ")")]
            [:a {:class "button quiet" :href (if (= :approved state) "/approved" "/")} (if (= :approved state) "See approvals" "Done")])])])))

(defn approved-page [{:keys [vault approvals waiting ending]}]
  (document {:vault vault :tab :approved :title "Approved" :waiting waiting}
    [:h1 "Approved"]
    (if (empty? approvals)
      (empty-state :approved "No agent can use anything")
      [:ul {:class "tags"}
       (for [{:keys [id ends days of used isaac] :as a} approvals]
         [:li {:class "tag"}
          [:div {:class "row"} (tag-head (assoc a :detail (str (KIND (:action a)) " · " isaac)))
           (when (not= id ending)
             [:button {:type "button" :class "deny small" :aria-label (str "End approval for " (:site a))} "End"])]
          [:div {:class "life"}
           (if days [:progress {:max of :value days :aria-label "Time left"}] [:span {:class "forever" :aria-hidden "true"}])
           [:p [:span ends] [:span {:class "used"} used]]]
          (when (= id ending)
            [:div {:class "confirm" :role "group" :aria-label "End this approval?"}
             [:button {:type "button" :class "end"} "End it"] [:button {:type "button" :class "deny"} "Keep"]])])])))

(defn activity-page [{:keys [vault days waiting]}]
  (document {:vault vault :tab :activity :title "Activity" :waiting waiting}
    [:h1 "Activity"]
    (if (empty? days)
      (empty-state :activity "Nothing has happened yet")
      (for [[day rows] days]
        [:section [:h2 day]
         [:ol {:class "log"}
          (for [{:keys [kind what site time by]} rows]
            [:li {:class (name kind)} [:span {:class "dot"} (icon (case kind :ok :check :no :cross :use :call :login :login))]
             [:p [:b what] " " site (when by [:span {:class "by"} by])] [:time time]])]]))))

(defn devices-page [{:keys [vault devices waiting]}]
  (document {:vault vault :tab :devices :title "Devices" :waiting waiting}
    [:h1 "Devices"]
    [:ul {:class "tags"}
     (for [{:keys [label kind added used this?]} devices]
       [:li {:class "tag device"}
        [:div {:class "tag-head"} [:span {:class "kind"} (icon kind)]
         [:div [:p {:class "site"} label] [:p {:class "detail"} (if this? "This device" added)] [:p {:class "detail"} used]]]
        (when (< 1 (count devices))
          [:button {:type "button" :class "deny small" :aria-label (str "Remove " label)} "Remove"])])]
    [:a {:class "button add" :href "/enroll"} "Add a device"]))
