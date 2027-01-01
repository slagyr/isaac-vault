(ns isaac.vault.features.local-address-steps
  (:require [gherclj.core :refer [after-scenario defgiven defthen defwhen helper!]]
            [isaac.vault.features.local-address-helpers :as local-address-helpers]))

(helper! isaac.vault.features.local-address-helpers)
(after-scenario local-address-helpers/clean!)
(defgiven "programs may use the local address with pass \"{pass:string}\"" local-address-helpers/allow!)
(defgiven "practice API \"{site:string}\" answers \"{first:string}\" and later \"{later:string}\"" local-address-helpers/pieces!)
(defwhen "a program sends \"{method:string}\" \"{target:string}\" with pass \"{pass:string}\"" local-address-helpers/send!)
(defthen "the program has received \"{first:string}\" before the answer is finished" local-address-helpers/first-piece)
(defthen "the program's finished answer is:" local-address-helpers/finished)
(defthen "the program's answer is cut off after \"{first:string}\"" local-address-helpers/cut-off)
(defthen "the program's finished answer does not contain \"{value:string}\"" local-address-helpers/does-not-contain)
