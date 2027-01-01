(ns serve
  "Prototypes of the vault's pages. Development only: mock data, loopback, no vault.
   bb prototypes/serve.clj [port]   then open http://127.0.0.1:8841/"
  (:require [clojure.string :as str] [isaac.vault.view :as view] [org.httpkit.server :as http]))

;; ---- mock data ------------------------------------------------------------------------------
(def TASKS {:id "req-7" :action "call" :site "task-board" :address "tasks.marigold.example" :may "Change a task" :left "4 min" :asked "1 min ago" :by "Scrapper" :isaac "Marigold" :length "month" :longest "standing"})
(def SHOP {:id "req-8" :action "login" :site "practice-shop" :address "shop.marigold.example" :may "Sign in as the agents' account" :left "2 min" :asked "3 min ago" :by "Stella" :isaac "Longwave" :length "once" :longest "month"})
(def MODEL {:id "req-9" :action "call" :site "marigold-model" :address "model.marigold.example" :may "Ask the model" :left "5 min" :asked "just now" :by "Stella" :isaac "Longwave" :length "standing" :longest "standing"})
(def LONG {:id "req-10" :action "login" :site "the-very-long-name-of-a-site-nobody-shortened-in-time" :address "a-rather-long-subdomain.of-some.department.marigold.example" :may "Sign in as the agents' account" :left "1 min" :asked "4 min ago" :by "An agent with a rather long name" :isaac "Marigold" :length "once" :longest "day"})
(def APPROVALS [{:id "a1" :action "call" :site "marigold-model" :ends "Until you end it" :used "412 today" :isaac "Longwave"}
                {:id "a2" :action "call" :site "task-board" :ends "29 days left" :days 29 :of 30 :used "3 today" :isaac "Marigold"}
                {:id "a3" :action "login" :site "practice-shop" :ends "2 hours left" :isaac "Longwave" :days 2 :of 24 :used "Not used yet"}])
(def DAYS [["Today" [{:kind :use :what "Used" :site "marigold-model" :by "412 times" :time "14:02"}
                     {:kind :ok :what "Approved" :site "task-board" :by "stella-phone, 30 days" :time "12:39"}
                     {:kind :no :what "Refused" :site "task-board" :by "Delete a task" :time "12:39"}]]
           ["Yesterday" [{:kind :login :what "Signed in" :site "practice-shop" :time "17:20"}
                         {:kind :no :what "Denied" :site "practice-shop" :by "stella-mac" :time "17:02"}]]])
(def PHONE {:label "stella-phone" :kind :phone :added "Added Dec 30" :used "Used today"})
(def MAC {:label "stella-mac" :kind :mac :added "Added Jan 1" :used "Not used yet" :this? true})

;; page -> [[switch [[value label] …]] …], render
(def PAGES
  {"waiting" {:title "Waiting" :switches [["requests" [["one" "One"] ["several" "Three"] ["long" "A very long name"] ["none" "None"]]]]
              :draw (fn [{:strs [requests]}] (view/waiting-page {:vault "Marigold" :requests ({"one" [TASKS] "several" [TASKS SHOP MODEL] "long" [LONG] "none" []} requests)}))}
   "request" {:title "Request" :switches [["asks" [["call" "To use a key"] ["login" "To sign in"] ["model" "For a model"] ["long" "A very long name"]]]
                                          ["state" [["open" "Open"] ["busy" "Passkey showing"] ["cancelled" "Passkey cancelled"] ["approved" "Approved"] ["denied" "Denied"] ["expired" "Too late"]]]
                                          ["waiting" [["1" "No others"] ["3" "Two more waiting"]]]]
              :draw (fn [{:strs [asks state waiting]}]
                      (let [r ({"call" TASKS "login" SHOP "model" MODEL "long" LONG} asks) open? (#{"open" "busy" "cancelled"} state)]
                        (view/request-page {:vault "Marigold" :request (assoc r :until ({"once" "This once" "day" "For 1 day" "month" "Until Jan 31" "year" "Until Jan 1, 2028" "standing" "Until you end it"} (:length r)))
                                            :state (keyword state) :waiting (- (parse-long waiting) (if open? 0 1))})))}
   "approved" {:title "Approved" :switches [["approvals" [["some" "Three"] ["none" "None"]]] ["waiting" [["0" "Nothing waiting"] ["2" "Two waiting"]]]]
               :draw (fn [{:strs [approvals waiting]}] (view/approved-page {:vault "Marigold" :approvals (if (= "some" approvals) APPROVALS []) :waiting (parse-long waiting)}))}
   "ending" {:title "End an approval" :switches [["which" [["a2" "Thirty days"] ["a1" "Until ended"]]]]
             :draw (fn [{:strs [which]}] (view/approved-page {:vault "Marigold" :approvals APPROVALS :waiting 0 :ending which}))}
   "activity" {:title "Activity" :switches [["days" [["two" "Two days"] ["none" "Nothing yet"]]]]
               :draw (fn [{:strs [days]}] (view/activity-page {:vault "Marigold" :days (if (= "two" days) DAYS []) :waiting 0}))}
   "devices" {:title "Devices" :switches [["devices" [["two" "Phone and Mac"] ["one" "Only one"]]]]
              :draw (fn [{:strs [devices]}] (view/devices-page {:vault "Marigold" :devices (if (= "two" devices) [PHONE MAC] [MAC]) :waiting 0}))}})
(def ORDER ["waiting" "request" "approved" "ending" "activity" "devices"])

(def JOURNEY
  [["A request is waiting" "waiting" {"requests" "one"}
    "You open the vault on your phone. Its own name is at the top; one vault can serve several Isaacs, and each request says which one asked. Each thing waiting is a key tag: who asked and when, how long they want it for, and the time left to answer. The bar at the bottom reaches every page, so you never edit an address."
    "Are these the right four places: Waiting, Approved, Activity, Devices?"]
   ["You decide, and for how long" "request" {"asks" "call" "state" "open" "waiting" "1"}
    "What is asked, where it goes, and what it may do. The length the agent asked for is picked; change it here before you approve. Each site has a longest length it allows."
    "Micah, 2027-01-01: add one year. Done."]
   ["A model provider" "request" {"asks" "model" "state" "open" "waiting" "1"}
    "The same page for a provider. \"Until I end it\" is already picked, so you approve once and it keeps working."
    "Should the usual length for each site be picked for you like this?"]
   ["Approved" "request" {"asks" "call" "state" "approved" "waiting" "3"}
    "After your passkey. If more is waiting, the button goes to the next one."
    "Go to the next by button, or jump there by itself?"]
   ["What agents can use now" "approved" {"approvals" "some" "waiting" "0"}
    "Every approval in force, how long it has left, and how much it was used. Today there is no such page."
    "Is anything missing that you would want to see here?"]
   ["Taking one back" "ending" {"which" "a2"}
    "End asks once more, in place. Ending stops the agents at once, and cuts an answer that is still coming."
    "Should ending need your passkey, or is this enough?"]
   ["What happened" "activity" {"days" "two"}
    "Approvals, uses and refusals by day. Many uses of one site are one line with a number."
    "Is this enough detail?"]
   ["Your devices" "devices" {"devices" "two"}
    "The devices that can approve. Today adding or removing one needs a command on the vault's computer, and there can be only two."
    "May a device you already have add another one from here, without that command?"]])

;; ---- viewer: looks unlike the product -------------------------------------------------------
(defn- query [s] (into {} (for [p (str/split (or s "") #"&") :when (seq p)] (let [[k v] (str/split p #"=" 2)] [k (or v "")]))))
(defn- qs [m] (str/join "&" (for [[k v] m] (str k "=" v))))
(defn- chosen [page q] (into {} (for [[s options] (:switches (PAGES page))] [s (let [v (get q s)] (if (some #(= v (first %)) options) v (ffirst options)))])))
;; The pages' own links, pointed at the prototypes, so the frames can be clicked through.
(defn- relink [html]
  (-> html
      (str/replace #"href=\"/approval/[^\"]*\"" "href=\"/bare/request\"")
      (str/replace #"href=\"/(approved|activity|devices)\"" "href=\"/bare/$1\"")
      (str/replace "href=\"/enroll\"" "href=\"/bare/devices\"")
      (str/replace "href=\"/\"" "href=\"/bare/waiting\"")))

(defn- bare [page state] (str "/bare/" page "?" (qs state)))
(defn- frames [src]
  [:div {:class "frames"}
   (for [[label w h scale] [["Phone" 390 844 "s1"] ["Desktop" 1100 760 "s2"]]]
     [:figure {:class scale} [:figcaption label] [:div {:class "frame"} [:iframe {:src src :width w :height h :title label}]]])])
(defn- shell [title & body]
  (str "<!doctype html>" (view/render [:html {:lang "en"} [:head [:meta {:charset "utf-8"}] [:meta {:name "viewport" :content "width=device-width"}] [:title title] [:link {:rel "stylesheet" :href "/viewer.css"}]]
                                      [:body [:header [:a {:href "/"} "Vault prototypes"] [:nav (for [p ORDER] [:a {:href (str "/page/" p)} (:title (PAGES p))])] [:a {:class "go" :href "/journey/1"} "Journey"]] body]])))
(defn- page-view [page q]
  (let [state (chosen page q)]
    (shell (:title (PAGES page))
      [:section {:class "switches"} [:h1 (:title (PAGES page)) [:small " Proposal, asked for by Micah 2027-01-01"]]
       (for [[s options] (:switches (PAGES page))]
         [:div [:b s] (for [[v label] options] [:a {:href (str "/page/" page "?" (qs (assoc state s v))) :aria-current (when (= v (state s)) "true")} label])])]
      (frames (bare page state)))))
(defn- journey-view [n]
  (let [[title page state note ask] (JOURNEY (dec n)) total (count JOURNEY)]
    (shell title
      [:section {:class "step"} [:p {:class "n"} (str "Step " n " of " total)] [:h1 title] [:p note] [:p {:class "ask"} ask]
       [:p {:class "move"} (when (< 1 n) [:a {:id "prev" :href (str "/journey/" (dec n))} "← Previous"]) (if (< n total) [:a {:id "next" :href (str "/journey/" (inc n))} "Next →"] [:span "That was the last step"])
        [:a {:class "switch" :href (str "/page/" page "?" (qs state))} "Switches"]]]
      (frames (bare page state))
      [:script {:src "/viewer.js"}])))

(def VIEWER-CSS "*{box-sizing:border-box}body{margin:0;background:#26262b;color:#eee;font:15px/1.45 system-ui}a{color:#ffd9f2}header{display:flex;flex-wrap:wrap;gap:16px;align-items:center;padding:10px 20px;background:#17171a}header a{text-decoration:none}header nav{display:flex;gap:14px;flex:1;flex-wrap:wrap}.go{background:#ff7ac8;color:#200616;padding:6px 14px;font-weight:700}section{padding:14px 20px;max-width:1100px}h1{font-size:22px;margin:0 0 6px}small{font-size:13px;color:#ff7ac8;font-weight:400}p{margin:0 0 8px;max-width:75ch}.n{color:#ff7ac8}.ask{font-weight:700;font-size:17px;border-left:4px solid #ff7ac8;padding-left:10px}.move{display:flex;gap:18px;align-items:center}.move #next,.move #prev{background:#ff7ac8;color:#200616;padding:8px 16px;text-decoration:none;font-weight:700}.switches div{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:6px 0}.switches b{width:90px}.switches div a{padding:4px 10px;border:1px solid #555;text-decoration:none}.switches a[aria-current]{background:#ff7ac8;color:#200616}.frames{display:flex;gap:28px;padding:6px 20px 30px;align-items:flex-start;flex-wrap:wrap}figure{margin:0}figcaption{color:#aaa;margin-bottom:6px}.frame{overflow:hidden;border:1px solid #555;background:#fff}iframe{border:0;display:block;transform-origin:0 0}.s1 .frame{width:312px;height:676px}.s1 iframe{transform:scale(.8)}.s2 .frame{width:770px;height:532px}.s2 iframe{transform:scale(.7)}")
(def VIEWER-JS "addEventListener('keydown',e=>{const a=document.getElementById({ArrowRight:'next',ArrowLeft:'prev'}[e.key]);if(a)a.click()})")

(defn handler [{:keys [uri query-string]}]
  (let [ok (fn [type body] {:status 200 :headers {"Content-Type" (str type "; charset=utf-8") "Cache-Control" "no-store"} :body body})
        q (query query-string) [_ kind arg] (re-matches #"/(page|bare|journey)/([a-z0-9]+)" uri)]
    (cond
      (= "/vault.css" uri) (ok "text/css" (slurp "resources/isaac/vault/vault.css"))
      (= "/viewer.css" uri) (ok "text/css" VIEWER-CSS)
      (= "/viewer.js" uri) (ok "text/javascript" VIEWER-JS)
      (= "/" uri) {:status 302 :headers {"Location" "/journey/1"}}
      (and (= kind "page") (PAGES arg)) (ok "text/html" (page-view arg q))
      (and (= kind "bare") (PAGES arg)) (update (ok "text/html" (relink ((:draw (PAGES arg)) (chosen arg q)))) :headers assoc "Content-Security-Policy" "default-src 'self'")
      (and (= kind "journey") (get JOURNEY (dec (or (parse-long arg) 0)))) (ok "text/html" (journey-view (parse-long arg)))
      :else {:status 404 :body "no such prototype"})))

(defn check! []
  (doseq [[title page state] JOURNEY]
    (assert (= state (chosen page state)) (str "journey step does not resolve: " title))
    (assert (str/starts-with? ((:draw (PAGES page)) state) "<!doctype"))))

(let [port (parse-long (or (first *command-line-args*) "8841"))]
  (check!)
  (http/run-server handler {:ip "127.0.0.1" :port port})
  (println (str "Vault prototypes: http://127.0.0.1:" port "/"))
  @(promise))
