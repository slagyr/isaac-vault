(ns isaac.vault.page
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [isaac.vault.broker :as broker])
  (:import (java.net URI)))

(def HEADERS {"Cache-Control" "no-store" "X-Content-Type-Options" "nosniff"
              "Content-Security-Policy" "default-src 'self'; frame-ancestors 'none'"
              "Referrer-Policy" "no-referrer"})

(defn approval-route? [path]
  (or (#{"/" "/approval.js"} path) (str/starts-with? path "/approval/")))

(defn- resource [name] (slurp (io/resource (str "isaac/vault/" name)) :encoding "UTF-8"))

(defn- html-escape [s]
  (str/escape s {\< "&lt;" \> "&gt;" \& "&amp;" \" "&quot;" \' "&#39;"}))

(defn- html [body]
  [200 (assoc HEADERS "Content-Type" "text/html; charset=utf-8") body])

(defn- waiting-list [broker]
  (let [rows (broker/pending broker)]
    (str/replace (resource "waiting.html") "{{requests}}"
                 (if (seq rows)
                   (str "<ul>" (apply str (for [{:keys [id summary]} rows]
                                            (str "<li><a href=\"/approval/" (html-escape id) "\">"
                                                 (html-escape summary) "</a></li>"))) "</ul>")
                   "<p>No requests are waiting.</p>"))))

(defn- approval-page [broker path]
  (when-let [[_ id] (re-matches #"/approval/(req-[1-9][0-9]{0,18})" path)]
    (when-let [{:keys [summary expires passkey-duration]} (broker/pending-request broker id)]
      (let [values {"id" id "summary" summary "expires" expires "passkey-duration" passkey-duration}]
        (html (str/replace (resource "approval.html") #"\{\{(id|summary|expires|passkey-duration)\}\}"
                           (fn [[_ key]] (html-escape (get values key)))))))))

(defn response [broker origin method path hosts origins]
  (let [allowed? (and (= "GET" method) (= [(.getAuthority (URI. origin))] (vec hosts))
                      (or (empty? origins) (= [origin] (vec origins))))]
    (or (when allowed?
          (case path
            "/" (html (waiting-list broker))
            "/approval.js" [200 (assoc HEADERS "Content-Type" "text/javascript; charset=utf-8") (resource "approval.js")]
            (approval-page broker path)))
        [404 (assoc HEADERS "Content-Type" "text/plain; charset=utf-8") "not found"])))
