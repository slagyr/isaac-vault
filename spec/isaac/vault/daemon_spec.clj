(ns isaac.vault.daemon-spec
  (:require [isaac.vault.daemon :as sut]
            [isaac.vault.json :as json]
            [speclj.core :refer :all])
  (:import (java.net URI StandardProtocolFamily UnixDomainSocketAddress)
           (java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers)
           (java.nio.channels Channels SocketChannel)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.time Duration)))

(defn- with-daemon [exercise]
  (let [path (Files/createTempDirectory "vault-daemon-" (make-array FileAttribute 0))
        socket (.resolve path "agent")
        config {:socket-path (str socket) :db-path (str (.resolve path "vault.db"))
                :client-port 0 :agent-user (System/getProperty "user.name")
                :approval-origin "https://approval.example:8443" :credentials []
                :policy {} :mac-key (byte-array 32) :vault (constantly nil)
                :executor {:navigate! (constantly nil) :perform! (constantly nil)}}]
    (try
      (with-open [daemon (sut/start! config)] (exercise daemon socket))
      (finally
        (with-open [entries (Files/list path)]
          (doseq [p (iterator-seq (.iterator entries))] (Files/deleteIfExists p)))
        (Files/delete path)))))

(defn- agent-call [path msg]
  (with-open [channel (SocketChannel/open StandardProtocolFamily/UNIX)]
    (.connect channel (UnixDomainSocketAddress/of path))
    (let [out (Channels/newOutputStream channel)]
      (.write out (.getBytes (str msg "\n") java.nio.charset.StandardCharsets/UTF_8))
      (json/read-json (json/read-utf8 (Channels/newInputStream channel))))))

(describe "Daemon transports"
  (it "answers request/status on the configured Unix socket, without client operations"
    (with-daemon (fn [_ socket]
                   (should= {"error" "unknown request"} (agent-call socket "{\"op\":\"status\",\"id\":\"req-1\"}"))
                   (should= {"error" "invalid request"} (agent-call socket "{\"op\":\"approve\"}")))))

  (it "serves the pending list over a loopback-only HTTP listener"
    (with-daemon
      (fn [{:keys [client-address]} _]
        (let [uri (URI. (str "http://" (.getHostString client-address) ":" (.getPort client-address) "/pending"))
              request (-> (HttpRequest/newBuilder uri) (.timeout (Duration/ofSeconds 3)) .GET .build)]
          (with-open [client (HttpClient/newHttpClient)]
            (let [response (.send client request (HttpResponse$BodyHandlers/ofString))]
              (should (.isLoopbackAddress (.getAddress client-address)))
              (should= 200 (.statusCode response))
              (should= [] (json/read-json (.body response)))))))))

  (it "does not unlink a replacement socket path when closed twice"
    (with-daemon
      (fn [daemon socket]
        (.close daemon)
        (spit (str socket) "replacement")
        (.close daemon)
        (should= "replacement" (if (Files/exists socket (make-array java.nio.file.LinkOption 0))
                                  (slurp (str socket)) :missing)))))
  )
