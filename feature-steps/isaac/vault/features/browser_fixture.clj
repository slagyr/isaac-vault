(ns isaac.vault.features.browser-fixture
  (:require [clojure.string :as str]
            [gherclj.core :as g]
            [isaac.vault.browser :as browser])
  (:import (java.nio.file Files Path)))

(defn- sites []
  (into {} (for [[[_action site] {:keys [pin]}] (g/get :policy)]
             [site (cond-> {:path "/sign-in" :success "#signed-in"
                            :credentials {:username "#username" :password "#password" :submit "button"}}
                     (not-empty (g/get-in [:practice-sites pin :one-time-code]))
                     (assoc :one-time-code {:code "#one-time-code" :submit "button"}))])))

(defn- node-path []
  (or (some (fn [dir]
              (let [node (.toAbsolutePath (Path/of dir (into-array String ["node"])))]
                (when (Files/isExecutable node) (str node))))
            (str/split (or (System/getenv "PATH") "") (re-pattern java.io.File/pathSeparator)))
      (throw (ex-info "Node.js is required for the browser features" {}))))

(defn fixture [^Path working]
  {:node-path (node-path)
   :script-path (str (.toAbsolutePath (Path/of "feature-steps/browser/practice.mjs" (make-array String 0))))
   :private-root (str working)
   :sites (sites)})

(defn sign-ins-file ^Path [] (.resolve ^Path (g/get :working) "sign-ins"))

(defn executor [working]
  (browser/executor (fixture working) #(hash-map :fixture {:sites (g/get :practice-sites)
                                                            :sign-ins (str (sign-ins-file))})))
