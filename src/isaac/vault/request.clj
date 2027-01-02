(ns isaac.vault.request
  (:require [c3kit.apron.schema :as schema]
            [clojure.string :as str]
            [isaac.vault.length :as length]))

(defn site? [x]
  (and (string? x) (boolean (re-matches #"[a-z0-9][a-z0-9-]{0,63}" x))))

(defn id? [v]
  (and (string? v) (boolean (re-matches #"req-[1-9][0-9]{0,18}" v))))

(def SITE {:type :string :validate site?})
(def LIMIT {:type :long :validate #(and (int? %) (pos? %))})
(def ACTIONS {"login" {:site SITE} "call" {:site SITE} "checkout" {:site SITE :max LIMIT}})

(defn plain-text? [max-length value]
  (and (string? value) (<= 1 (count value) max-length) (not (str/blank? value))
       (not (re-find #"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]" value))))

(defn validate [action params]
  (if-let [spec (get ACTIONS action)]
    (let [args (when (map? params) (dissoc params :crew :length))
          crew (:crew params)
          option (length/request-option (:length params))]
      (if (and (map? args) (= (set (keys spec)) (set (keys args)))
               (not (schema/error? (schema/validate spec args)))
               (or (not (contains? params :crew)) (plain-text? 64 crew))
               (or (not (contains? params :length)) option))
        (cond-> {:action action :params (into (sorted-map) args)}
          crew (assoc :crew crew)
          option (assoc :requested-length option))
        {:error "invalid params"}))
    {:error "unknown action"}))

(defn asker [{:keys [local-pass-name crew]}]
  (or local-pass-name crew "An agent"))

(defn summary [{:keys [action params]}]
  (case action
    "login" (str "log in to " (:site params))
    "call" (str "make calls to " (:site params))
    "checkout" (str "checkout on " (:site params) ", at most $" (:max params))))
