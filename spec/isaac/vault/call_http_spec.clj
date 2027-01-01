(ns isaac.vault.call-http-spec
  (:require [clojure.string :as str]
            [isaac.vault.call :as call]
            [isaac.vault.call-http :as sut]
            [isaac.vault.https-fixture :as https]
            [isaac.vault.integrity :as integrity]
            [speclj.core :refer :all])
  (:import (java.net Proxy ProxySelector)))

(def SAMPLE "marmalade<&!43")

(defn- invoke! [origin ssl opts]
  (sut/send! (merge {:ssl ssl :pin origin :header "Authorization" :prefix "Bearer "}
                    opts)
             (call/prepare {:method "PATCH" :path "/v1/%6f?item=%2f+7" :body {"done" true}})
             SAMPLE (constantly true) (atom {})))

(describe "Call transport over real TLS"
  (it "sends the exact target and only broker-selected headers"
    (let [seen (promise)
          {:keys [origin service]} (https/start!
                                     (fn [ex]
                                       (let [headers (.getRequestHeaders ex)]
                                         (deliver seen [(.getRequestMethod ex) (str (.getRequestURI ex))
                                                        (.getFirst headers "Authorization") (.getFirst headers "Accept")
                                                        (.getFirst headers "Content-Type") (.getFirst headers "Cookie")
                                                        (slurp (.getRequestBody ex))]))
                                       (https/send! ex 200 {"Content-Type" "application/json" "Set-Cookie" "private"
                                                            "Location" "https://elsewhere.example/private"} "{}")))]
      (with-open [_ service]
        (should= {:code 200 :content-type "application/json" :body "{}"} (invoke! origin (https/trust) {}))
        (should= ["PATCH" "/v1/%6f?item=%2f+7" (str "Bearer " SAMPLE) "*/*" "application/json; charset=UTF-8" nil "{\"done\":true}"]
                 (deref seen 1000 :not-sent)))))

  (it "does not send credentials to a peer whose certificate is untrusted or for a different host"
    (let [hits (atom 0)
          {:keys [origin service]} (https/start! #(do (swap! hits inc) (https/send! % 200 {} "ok")))]
      (with-open [_ service]
        (should= {:error "call not sent"} (invoke! origin nil {}))
        (should= {:error "call not sent"} (invoke! (str/replace origin "localhost" "127.0.0.1") (https/trust) {}))
        (should= 0 @hits))))

  (it "never consults the host's proxy selector for call routing"
    (let [routes (atom 0)
          previous (ProxySelector/getDefault)
          selector (proxy [ProxySelector] []
                     (select [_] (swap! routes inc) [Proxy/NO_PROXY])
                     (connectFailed [_ _ _]))
          {:keys [origin service]} (https/start! #(https/send! % 200 {} "ok"))]
      (with-open [_ service]
        (try
          (ProxySelector/setDefault selector)
          (should= 200 (:code (invoke! origin (https/trust) {})))
          (should= 0 @routes)
          (finally (ProxySelector/setDefault previous))))))

  (it "returns a redirect without following it, even within the same origin"
    (let [hits (atom [])
          {:keys [origin service]} (https/start!
                                     (fn [ex]
                                       (swap! hits conj (.getPath (.getRequestURI ex)))
                                       (https/send! ex 302 {"Location" "/different"} "moved")))]
      (with-open [_ service]
        (should= {:code 302 :content-type nil :body "moved"} (invoke! origin (https/trust) {}))
        (should= ["/v1/o"] @hits))))

  (it "does not replay a call when the server closes the connection without answering"
    (let [hits (atom 0)
          {:keys [origin service]} (https/start! (fn [ex] (slurp (.getRequestBody ex)) (swap! hits inc)))]
      (with-open [_ service]
        (should= {:error "call may have gone through"} (invoke! origin (https/trust) {}))
        (should= 1 @hits))))

  (it "does not retry an idempotent request or a service-unavailable response"
    (let [hits (atom 0)
          {:keys [origin service]} (https/start! (fn [ex]
                                                   (swap! hits inc)
                                                   (https/send! ex 503 {"Retry-After" "0"} "unavailable")))]
      (with-open [_ service]
        (should= {:code 503 :body "unavailable" :content-type nil}
                 (sut/send! {:ssl (https/trust) :pin origin :header "x-api-key"}
                            (call/prepare {:method "GET" :path "/"}) SAMPLE (constantly true) (atom {})))
        (should= 1 @hits))))

  (it "bounds the exchange even when a server receives the call but does not send headers"
    (let [received (promise) release (promise)
          {:keys [origin service]} (https/start! (fn [ex]
                                                   (slurp (.getRequestBody ex))
                                                   (deliver received true)
                                                   @release))]
      (with-open [_ service]
        (let [finished (future (invoke! origin (https/trust) {:timeout-ms 700}))]
          (try
            (should= true (deref received 2000 false))
            (should= {:error "call may have gone through"} (deref finished 2500 :exceeded-deadline))
            (finally (deliver release true)))))))

  (it "uses a total deadline even while the server keeps the connection active"
    (let [finished (promise)
          {:keys [origin service]} (https/start!
                                     (fn [ex]
                                       (.sendResponseHeaders ex 200 0)
                                       (with-open [out (.getResponseBody ex)]
                                         (loop []
                                           (when-not (realized? finished)
                                             (.write out (int \x))
                                             (.flush out)
                                             (deref finished 50 nil)
                                             (recur))))))]
      (with-open [_ service]
        (let [result (future (invoke! origin (https/trust) {:timeout-ms 800}))]
          (try
            (should= {:code 200 :content-type nil :body nil} (deref result 2200 :exceeded-deadline))
            (finally (deliver finished true)))))))

  (it "invalidates the key on 401, before consuming the response body"
    (let [noticed (promise)
          observed (promise)
          {:keys [origin service]} (https/start! (fn [exchange]
                                                   (.sendResponseHeaders exchange 401 1)
                                                   (deliver observed (deref noticed 3000 false))
                                                   (.write (.getResponseBody exchange) (int 120))))]
      (with-open [_ service]
        (should= {:code 401 :content-type nil :body "x"}
                 (sut/send! {:ssl (https/trust) :pin origin :header "x-api-key"
                             :reject-key! #(deliver noticed true)}
                            {:method "GET" :target "/"} "401" (constantly true) (atom {})))
        (should= true (deref observed 3500 false)))))

  (it "blanks a status code matching a credential and detects more encoded representations"
    (let [{:keys [origin service]} (https/start! #(https/send! % 200 {"Content-Type" "text/x-200"} "key=200"))]
      (with-open [_ service]
        (should= {:code nil :content-type "text/x-   " :body "key=   "}
                 (sut/send! {:ssl (https/trust) :pin origin :header "x-api-key"}
                            (call/prepare {:method "GET" :path "/"}) "200" (constantly true) (atom {})))))
    (let [r (sut/redactor "a*'()~")]
      (doseq [variant ["a%2A'()~" "a%2A%27%28%29~" "&#97;&#42;&#39;&#40;&#41;&#126;"
                       "\\u0061\\u002a\\u0027\\u0028\\u0029\\u007e"]]
        (should= (apply str (repeat (count variant) \space)) (sut/scrub r variant)))))

  (it "returns the status without returning non-UTF-8 bytes"
    (let [{:keys [origin service]} (https/start! #(https/send! % 206 {} (byte-array [(unchecked-byte 255)])))]
      (with-open [_ service]
        (should= {:code 206 :content-type nil :body nil} (invoke! origin (https/trust) {})))))

  (it "cuts text at a UTF-8 boundary and never emits a clipped key fragment"
    (let [prefix (apply str (repeat (- 8192 2) "z"))
          {:keys [origin service]} (https/start! #(https/send! % 201 {} (str prefix SAMPLE "東" prefix)))]
      (with-open [_ service]
        (should= {:code 201 :content-type nil :body (str prefix "  ") :truncated true}
                 (invoke! origin (https/trust) {}))))
    (let [prefix (apply str (repeat (dec 8192) "z"))
          {:keys [origin service]} (https/start! #(https/send! % 201 {} (str prefix "東京")))]
      (with-open [_ service]
        (should= {:code 201 :content-type nil :body prefix :truncated true}
                 (invoke! origin (https/trust) {})))))

  (it "scrubs plain, URL, HTML, base64 and escaped JSON forms from body and content type"
    (let [base64 (.encodeToString (java.util.Base64/getEncoder) (integrity/utf8 SAMPLE))
          disguised [(str/upper-case SAMPLE) "marmalade%3C%26%2143" "marmalade&lt;&amp;!43" base64
                     "marmalade\\u003c\\u0026!43"]
          {:keys [origin service]} (https/start! #(https/send! % 200 {"Content-Type" (str "text/x-" base64)}
                                                             (str/join "\n" disguised)))]
      (with-open [_ service]
        (let [result (invoke! origin (https/trust) {})]
          (should= 200 (:code result))
          (doseq [variant disguised] (should-not-contain variant (pr-str result)))))))
  )
