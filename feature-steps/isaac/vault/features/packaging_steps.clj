(ns isaac.vault.features.packaging-steps
  (:require [gherclj.core :refer [defgiven defthen defwhen helper!]]
            [isaac.vault.features.packaging-helpers :as packaging-helpers]))

(helper! isaac.vault.features.packaging-helpers)

(defgiven "a package host with agent user \"{agent:string}\" and build user \"{build:string}\"" packaging-helpers/host!)
(defgiven "commit \"{sha:string}\" is published" packaging-helpers/published!)
(defgiven "the package script is owned by \"{owner:string}\" with mode \"{mode:string}\"" packaging-helpers/script!)
(defgiven "these programs are on the host:" packaging-helpers/programs!)
(defgiven "version \"{sha:string}\" is installed and in use" packaging-helpers/installed!)
(defgiven "the \"{step:string}\" step will fail" packaging-helpers/fail-step!)

(defwhen "the package script is run as root with \"{sha:string}\"" packaging-helpers/run-package!)

(defthen "the package exit code is {n:int}" packaging-helpers/exit)
(defthen "the package output contains \"{s:string}\"" packaging-helpers/output-contains)
(defthen "the package host is unchanged" packaging-helpers/unchanged)
(defthen "version \"{sha:string}\" is installed with:" packaging-helpers/installed)
(defthen "version \"{sha:string}\" is not installed" packaging-helpers/not-installed)
(defthen "the command runs version \"{sha:string}\"" packaging-helpers/command-version)
(defthen "these ran only as \"{user:string}\":" packaging-helpers/ran-as)
