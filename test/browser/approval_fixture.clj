(ns browser.approval-fixture
  (:require [isaac.vault.broker :as broker]
            [isaac.vault.daemon :as daemon]
            [isaac.vault.integrity :as integrity]
            [isaac.vault.json :as json]
            [isaac.vault.store :as store])
  (:import (java.nio.file Files Path)
           (java.nio.file.attribute FileAttribute)))

(defn- report! [value]
  (println (json/write-json value))
  (flush))

(defn -main [origin scratch code]
  ;; Use a short, private directory for the Unix socket (including on macOS).
  (let [dir (Files/createTempDirectory (Path/of scratch (make-array String 0)) "v-" (make-array FileAttribute 0))]
    (with-open [vault (daemon/start!
                        {:socket-path (str (.resolve dir "agent")) :db-path (str (.resolve dir "vault.db"))
                         :client-port 0 :agent-user (System/getProperty "user.name") :approval-origin origin
                         :name "Marigold" :credentials [] :mac-key (byte-array 32)
                         :enrollment {:code-hash (integrity/hash-edn code) :expires Long/MAX_VALUE}
                         :policy {["login" "orchard"] {:tier :per-use :ref "fruit" :pin "https://orchard.example"}
                                  ["login" "garden-log"] {:tier :lease :lease-seconds 2592000 :ref "fruit"
                                                          :pin "https://garden.example"}}
                         :vault (constantly {:username "bibelot"})
                         :executor {:navigate! (fn [pin _] {:origin pin}) :perform! (constantly true)}})]
      (let [broker (:broker vault)
            sites ["garden-log" "orchard" "orchard" "orchard" "orchard"]
            ids (mapv (fn [site] (:id (broker/request! broker "login" {:site site :crew "Bibelot"}))) sites)]
        (report! {:port (.getPort (:client-address vault)) :ids ids})
        (doseq [_ (line-seq (java.io.BufferedReader. *in*))]
          (report! {:requests (mapv #(broker/status broker %) ids)
                    :audit (mapv #(update % :event str) (store/audit-events (:conn broker)))}))))))
