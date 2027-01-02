(ns isaac.vault.features.devices-steps
  (:require [gherclj.core :refer [defgiven defwhen helper!]]
            [isaac.vault.features.devices-helpers]))

(helper! isaac.vault.features.devices-helpers)

(defgiven "key \"{actor:string}\" lets in \"{label:string}\"" devices-helpers/let-in!)
(defgiven "\"{label:string}\" registered with its code" devices-helpers/registered!)
(defwhen "\"{label:string}\" registers with its code" devices-helpers/register!)
(defwhen "\"{label:string}\" registers with the code for \"{owner:string}\"" devices-helpers/register-with-code-for!)
(defwhen "the client asks to let in \"{label:string}\" without a passkey" devices-helpers/no-passkey!)
(defwhen "the passkey answer of \"{actor:string}\" for \"{id:string}\" is used to let in \"{label:string}\"" devices-helpers/crossed-answer!)
(defwhen "key \"{actor:string}\" removes \"{label:string}\"" devices-helpers/remove!)
