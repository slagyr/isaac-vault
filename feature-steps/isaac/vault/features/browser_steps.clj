(ns isaac.vault.features.browser-steps
  (:require [gherclj.core :refer [defgiven defthen defwhen helper!]]
            [isaac.vault.features.browser-helpers :as browser-helpers]))

(helper! isaac.vault.features.browser-helpers)

(defgiven "these practice sites accept:" browser-helpers/practice-sites!)
(defgiven "actions run in a real browser" browser-helpers/real-browser!)
(defgiven "practice site \"{origin:string}\" redirects its sign-in page to \"{target:string}\"" browser-helpers/redirect!)
(defgiven "practice site \"{origin:string}\" embeds its sign-in form from \"{target:string}\"" browser-helpers/embed!)
(defgiven "practice site \"{origin:string}\" also sets a cookie for \"{target:string}\"" browser-helpers/extra-cookie!)
(defwhen "the agent collects session \"{id:string}\"" browser-helpers/collect!)
(defthen "the collected session opens \"{url:string}\" signed in as \"{username:string}\"" browser-helpers/signed-in!)
(defthen "practice site \"{origin:string}\" received {n:int} sign-in" browser-helpers/sign-ins)
(defthen "practice site \"{origin:string}\" received {n:int} sign-ins" browser-helpers/sign-ins)
(defthen "the collected session has cookies only for \"{domain:string}\"" browser-helpers/cookie-domain)
