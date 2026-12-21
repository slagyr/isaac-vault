(ns isaac.vault.leak-scan
  (:require [clojure.string :as str])
  (:import (java.io InputStream)
           (java.nio.charset StandardCharsets)))

(defn contains-token? [^InputStream input ^String token]
  (loop [overlap ""]
    (let [chunk (.readNBytes input 4096)]
      (when (pos? (alength chunk))
        (let [window (str overlap (String. chunk StandardCharsets/ISO_8859_1))]
          (or (str/includes? window token)
              (recur (subs window (max 0 (- (count window) (dec (count token))))))))))))

(defn environment-hits [token launchd process-lines]
  (let [hits (mapcat (fn [line]
                       (when (str/includes? line token)
                         (or (seq (keep (fn [[_ k value]] (when (str/includes? value token) (str "env " k)))
                                        (re-seq #"(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=(.*?)(?=\s[A-Za-z_][A-Za-z0-9_]*=|$)" line)))
                             ["agent process environment or arguments"])))
                     process-lines)]
    (vec (distinct (cond-> (vec hits) (str/includes? launchd token) (conj "launchd environment"))))))

;; Token lifetime is limited to an anonymous pipe and this root-owned scanner's memory.
;; O_NONBLOCK plus fstat prevents an agent-controlled FIFO/device from hanging the setup.
(def FILE_SCAN
  "use strict; use warnings; use Fcntl qw(O_RDONLY O_NONBLOCK O_NOFOLLOW S_ISREG); use File::Find;
   my $token = <STDIN>; length($token // '') or die;
   my $home = shift; chdir($home) or die;
   sub scan_file {
     my ($p) = @_;
     die if -l $p;
     return unless -f _;
     sysopen(my $fh, $p, O_RDONLY|O_NONBLOCK|O_NOFOLLOW) or die;
     my @s = stat($fh); @s && S_ISREG($s[2]) or die;
     my $tail = '';
     while (1) {
       my $n = sysread($fh, my $buf, 4096); defined($n) or die; last unless $n;
       $buf = $tail . $buf;
       if (index($buf, $token) >= 0) { print $p, chr(0); last; }
       my $keep = length($token) - 1;
       $tail = length($buf) <= $keep ? $buf : substr($buf, length($buf) - $keep);
     }
   }
   for my $dir ('.config', '.isaac') { die if -l $dir; }
   for my $p ('.config/op', '.config/isaac/op-token', '.isaac/config') {
     die if -l '.config/isaac' || -l $p;
     next unless -e $p;
     if (-d $p) {
       local $SIG{__WARN__} = sub { die }; find({no_chdir=>1,wanted=>sub { scan_file($File::Find::name) }}, $p);
     } else { scan_file($p); }
   }")

(defn macos-hits [command! {:strs [name uid dir]} token]
  (when-not (and (string? name) (re-matches #"[0-9]+" (or uid "")) (str/starts-with? (or dir "") "/"))
    (throw (ex-info "invalid agent account" {})))
  (let [process-lines (str/split-lines (command! ["/bin/ps" "-Eww" "-U" uid "-o" "command="]))
        launchd (command! ["/bin/launchctl" "asuser" uid "/bin/launchctl" "getenv" "OP_SERVICE_ACCOUNT_TOKEN"])
        hits (command! ["/usr/bin/perl" "-e" FILE_SCAN dir] token)
        paths (for [p (remove empty? (str/split hits #"\u0000"))]
                (str "~" name "/" (str/replace p #"\p{Cntrl}" "?")))]
    (into (environment-hits token launchd process-lines) paths)))
