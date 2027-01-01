(ns isaac.vault.features.call-steps
  (:require [gherclj.core :refer [after-scenario defgiven defthen defwhen helper!]]
            [isaac.vault.features.call-helpers :as call-helpers]))

(helper! isaac.vault.features.call-helpers)
(after-scenario call-helpers/clean!)

(defgiven "these practice APIs accept:" call-helpers/practice-apis!)
(defgiven "site \"{site:string}\" allows only these calls:" call-helpers/allow!)
(defgiven "practice API \"{from:string}\" redirects to \"{to:string}\"" call-helpers/redirect!)
(defgiven "practice API \"{origin:string}\" repeats the key in its answer" call-helpers/echo!)
(defwhen "the agent calls \"{site:string}\":" call-helpers/call!)
(defthen "practice API \"{origin:string}\" received {n:int} calls" call-helpers/received)

(defthen #"^1Password was read (\d+) times? for \"([^\"]+)\"$" call-helpers/read-count)
(defwhen "the key for \"{ref:string}\" was replaced with \"{key:string}\"" call-helpers/replace-key!)
