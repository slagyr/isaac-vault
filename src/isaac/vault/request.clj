(ns isaac.vault.request
  (:require [c3kit.apron.schema :as schema]))

(defn site? [x]
  (and (string? x) (boolean (re-matches #"[a-z0-9][a-z0-9-]{0,63}" x))))

(defn id? [v]
  (and (string? v) (boolean (re-matches #"req-[1-9][0-9]{0,18}" v))))

(def SITE {:type :string :validate site?})
(def LIMIT {:type :long :validate #(and (int? %) (pos? %))})
(def ACTIONS {"login" {:site SITE} "call" {:site SITE} "checkout" {:site SITE :max LIMIT}})

(defn validate [action params]
  (if-let [spec (get ACTIONS action)]
    (if (and (map? params) (= (set (keys spec)) (set (keys params)))
             (not (schema/error? (schema/validate spec params))))
      {:action action :params (into (sorted-map) params)}
      {:error "invalid params"})
    {:error "unknown action"}))

(defn summary [{:keys [action params]}]
  (case action
    "login" (str "log in to " (:site params))
    "call" (str "make calls to " (:site params))
    "checkout" (str "checkout on " (:site params) ", at most $" (:max params))))
