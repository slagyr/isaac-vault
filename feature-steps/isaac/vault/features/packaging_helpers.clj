(ns isaac.vault.features.packaging-helpers
  (:require [clojure.java.shell :as shell]
            [clojure.string :as str]
            [gherclj.core :as g]
            [isaac.vault.json :as json]))

(defn host! [agent builder]
  (g/assoc! :package-host {:agent agent :builder builder :versions {} :commits []}))

(defn published! [sha] (g/update-in! [:package-host :commits] conj sha))

(defn- owner-uid [owner] (if (= owner "root") 0 501))

(defn script! [owner mode]
  (g/assoc-in! [:package-host :script] {:uid (owner-uid owner) :mode (Integer/parseInt mode 8)}))

(defn programs! [{:keys [headers rows]}]
  (doseq [[name owner] (cons headers rows)]
    (g/assoc-in! [:package-host :programs name] {:uid (owner-uid owner)})))

(defn installed! [sha]
  (g/update! :package-host #(-> % (assoc-in [:versions sha] {}) (assoc :command sha))))

(defn fail-step! [step] (g/assoc-in! [:package-host :failure] (str/replace step " " "_")))

(defn run-package! [sha]
  (let [input  (assoc (g/get :package-host) :version sha :runner "root")
        result (shell/sh "ruby" "test/packaging/scenario.rb" :in (json/write-json input))]
    (when-not (zero? (:exit result)) (throw (ex-info (:err result) {})))
    (g/assoc! :package-result (json/read-json (:out result)))))

(defn exit [n] (g/should= n (g/get-in [:package-result "exit"])))
(defn output-contains [s] (g/should (str/includes? (str/join "\n" (g/get-in [:package-result "lines"])) s)))
(defn command-version [sha] (g/should= sha (g/get-in [:package-result "command"])))
(defn not-installed [sha] (g/should-not (contains? (g/get-in [:package-result "versions"]) sha)))
(defn unchanged [] (g/should (g/get-in [:package-result "unchanged"])))

(defn installed [sha {:keys [rows]}]
  (doseq [[part owner writable] rows]
    (let [info (g/get-in [:package-result "versions" sha part])]
      (g/should info)
      (g/should= (owner-uid owner) (get info "uid"))
      (g/should= (= writable "yes") (pos? (bit-and 8r22 (get info "mode"))))
      (g/should-not (get info "acl")))))

(defn ran-as [user {:keys [headers rows]}]
  (g/should= (mapv (fn [[step]] [(str/replace step " " "_") user]) (cons headers rows))
             (g/get-in [:package-result "events"])))
