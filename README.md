# isaac-vault

A broker that lets Isaac agents request named actions without the model seeing
a secret. A human approves with a passkey or at a trusted terminal, and the broker runs the action with
credentials read from 1Password. See [the threat model](THREAT_MODEL.md) for
trust boundaries and work required before a production deployment.

## Develop

With Java 21+, Clojure CLI, Babashka, Gitleaks, OpenSSL, Ruby (with Minitest) and Node.js 22 installed:

```sh
bb hooks:install
(cd adapters/playwright && npm ci --ignore-scripts &&
  PLAYWRIGHT_BROWSERS_PATH=0 ./node_modules/.bin/playwright install --only-shell chromium webkit)
bb ci
```

The browser scenarios use real sandboxed headless Chromium with locally
intercepted practice pages and real loopback HTTPS fixtures, a fake vault,
and signed software passkeys. They
do not contact live sites or 1Password. `bb approval-browser` runs the real
approval page and daemon over loopback HTTPS in Chromium and WebKit. WebKit
is test-only; the installed release still contains only Chromium. Playwright
pins both browser revisions, and GitHub CI installs their OS dependencies.
Install the 1Password sidecar separately using `npm ci --ignore-scripts` in
`adapters/onepassword`.

## Install on macOS (operator only)

Run packaging and setup only from a trusted local operator terminal, never
from an Isaac session or an agent checkout. Pick and review a full commit SHA.
Use a dedicated **existing** local build account, distinct from the agent and
not an administrator (including no custom sudo grants). Packaging does not
create users. It uses a fresh work directory and home for the build account.

Create `/private/etc/isaac-vault-package.json` as root, with no inherited ACLs
or group/other write permissions. For example (replace the users and paths):

```json
{
  "agent-user": "cordelia",
  "build-user": "_vaultbuild",
  "java": "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/bin/java",
  "node": "/usr/local/bin/node",
  "tailscale": "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
  "clojure": "/usr/local/bin/clojure",
  "npm-cli": "/usr/local/lib/node_modules/npm/bin/npm-cli.js"
}
```

Use canonical paths outside agent control: no symlinks, ACLs, non-root
owners or group/other write permission on any path component. Supply the
actual `npm-cli.js`, not the `npm` symlink. Java 21+ must include `jar`, Node
22 must include npm, and Clojure CLI and its supporting files must be trusted.
A user-owned Homebrew installation does not meet this requirement. The build
account needs HTTPS access to GitHub, the dependency repositories, npm and the
Playwright browser CDN. The macOS tools (including system Ruby and a working
system Git) must already be available.

From a root shell, fetch the reviewed copy of the installer **by SHA** into
a fresh root-owned directory outside any checkout. Use the canonical
`/private/var` path, not its `/var` alias. Replace `SHA` with that same full
commit SHA before running:

```sh
set -eu
umask 077
SHA='<reviewed full commit SHA>'
PACKAGE_DIR=$(/usr/bin/mktemp -d /private/var/db/vault-package-script.XXXXXXXX)
/usr/bin/curl --fail --silent --show-error \
  "https://raw.githubusercontent.com/slagyr/isaac-vault/$SHA/bin/package" \
  --output "$PACKAGE_DIR/package"
/bin/chmod 0700 "$PACKAGE_DIR/package"
"$PACKAGE_DIR/package" "$SHA"
```

The script fetches and verifies the requested Git commit itself. It resolves
classpath jars, builds one jar containing `src` and `resources`, runs `npm ci
--ignore-scripts` for both sidecars, and downloads Playwright's pinned Chromium
headless shell as the build user. The release goes into
`/private/var/db/isaac-vault-versions/<sha>`. The script never overwrites a
version and only replaces `/usr/local/bin/isaac-vault` after the new release is
ready. If forcibly interrupted, inspect any leftover staging or version
directory before retrying; do not remove a version referenced by the command
or by an existing setup. Packaging never runs setup, reads tokens, creates
users, or changes launchd. Updating the wrapper does not update an existing
launchd configuration.

Use the printed `:java`, `:classpath` and `:tailscale` values in the setup
config, and the printed Node and script paths in `:onepassword` and `:browser`.
Invoke `sudo isaac-vault setup CONFIG` from a local terminal with the absolute
path of a root-owned EDN file. Setup takes these values in addition to `:policy`,
`:onepassword`, `:browser` (or `:executor-factory`), `:approval-origin`, `:agent-user` and
`:client-port` described below:

| Key | Value |
| --- | --- |
| `:broker-user`, `:witness-user` | Distinct unused local service-account names, e.g. `_isaacvault`, `_isaacwitness`. |
| `:java`, `:classpath` | Absolute canonical path of the trusted Java 21+ executable and a vector of absolute canonical jar paths. |
| `:tailscale` | Absolute canonical path of the trusted Tailscale CLI. Setup verifies but does not change Serve or Funnel. |
| `:approver-user` | Optional existing local operator account, distinct from the agent, broker and witness. If omitted, the terminal socket accepts only root. |
| `:funnel-origin` | The current public HTTPS origin. The approval origin must use a different, explicit HTTPS port. |

1. Reserve an unused loopback port on the trusted host. Configure Tailscale
   **Serve**, not Funnel, with `tailscale serve --bg --https="$APPROVAL_PORT"
   "http://127.0.0.1:$BROKER_PORT"`. Use the exact port-inclusive HTTPS origin
   reported by Serve. Do not proxy the broker from the public hostname/path
   or give the agent Tailscale operator privileges. Recheck after relay changes.
2. Remove old token copies and disable 1Password desktop-app CLI integration
   for the agent's account. Check cached sign-ins manually; searching files for
   a literal token cannot certify desktop integration, encrypted caches, old
   copies, or host-wide absence. Rotate any token previously reachable by the
   agent and use a read-only service account scoped to the dedicated vault.
3. Enter the new token at the masked prompt. Setup stages it in a root-private
   directory, checks active agent process launch environments, the launchd
   token variable, and the known Isaac/1Password config paths. It reports
   locations and will not install if it finds a copy or cannot finish the
   scan. It never removes operator-owned config, and refuses symlinks in
   scanned config trees rather than silently skipping them. If other paths or
   env loaders are used, audit those separately. Stop and inspect any partial
   install before retrying; setup will not replace existing service accounts,
   launchd files, or vault state.
4. Open `/enroll` at the exact approval origin in a current browser, enter the
   terminal-only code and register the first passkey within five minutes. Never
   paste the code into a chat or URL. Enroll a backup on a separate device
   before you need it (see below).
5. At a root terminal, use `sudo isaac-vault set-passphrase` and enter a
   strong, unique passphrase twice at the masked prompts. The terminal fallback
   stays disabled until this succeeds. The broker stores a salted PBKDF2 verifier
   in its private home, not the passphrase. Run the same command to rotate it.
6. Confirm `isaac-vault witness check` from a privileged operator context and
   monitor the witness job's stderr for `witness/missing-seq` and
   `witness/verification-failed`. The witness checks every minute; a transient
   commit/publication gap can warrant a second check. Forward its warnings and
   checkpoints independently if witness-host compromise is in scope. Before
   live use, verify the agent cannot read the token, edit the installed code,
   change Serve or write the witness journal.

The standalone `isaac-vault setup` is the privileged entry point. Do not run
this through Isaac's agent process.

### Manage devices

Open **Devices** at the configured approval origin. The page lists active
passkeys by label and shows recorded registration and last approval dates.
Choose a name for the new device and confirm with an existing passkey. On the
new device, open `/enroll` on the same vault and enter the one-time code. The
confirming passkey fixes the name; do not enter a separate label for a page
code. The vault allows one outstanding enrollment code. A new code replaces
it, it expires after five minutes, and five wrong attempts or a broker restart
invalidate a page code. Only hand the code to the intended device operator.

Any registered passkey can confirm a removal, including the device being
removed. The page shows how many approvals will end before prompting for the
passkey. It never removes the last active device. It permits up to ten active
devices; root recovery keeps its separate limit of two.

### Root recovery and lost devices

With one active passkey, run `sudo isaac-vault add-key` at the broker host's
root terminal. On a separate device, open `/enroll` at the exact configured
approval origin and enter the printed code and a distinct key label. Use the
code within five minutes, including completing the passkey prompt. It works
once; running `add-key` again replaces the previous code, and restarting the
broker discards it. Do not record the terminal session or share the code.
Either registered passkey can approve on its own. Keep the backup separate
from the primary and check that it works before relying on it.

If the phone is lost, run `sudo isaac-vault revoke-key ID` at the root
terminal, using the lost passkey's credential ID or label. The other key
continues to approve. `add-key` works only when exactly one active key remains
and a root code never registers a third device. Revocation never reopens first enrollment;
if no active key remains, `add-key` is unavailable and recovery requires an
operator. If the lost device had access to handed-off site sessions, revoke
those at the site as well.

## Approve a request

* Open **Waiting** (`/`) at the exact configured HTTPS approval origin. Each
  request shows the site, what is being asked, when the request was made, and
  the requested length. The crew name, if shown, is self-reported by Isaac;
  it does not determine authorization. Pick an allowed duration and choose
  **Approve** to sign that choice with your passkey, or **Deny**. Denying
  needs no passkey and never runs the action. Only the broker's own content
  may be served on the approval origin.
  Keep TLS termination on the dedicated Tailscale Serve port, preserve the
  original `Host` including the port, and never route this backend from Funnel.
* At a trusted local or SSH terminal on the broker host, run
  `isaac-vault approve REQ-ID` as the configured operator (or root). Check the
  broker summary and duration at the masked prompt before typing the passphrase.
  The prompt distinguishes the passkey policy from the one-time terminal approval.
  Never put the passphrase in a command, environment variable, pipe, or chat. A terminal
  alone is not proof of human presence; keep both the operator's account and the
  passphrase out of the agent's reach. This approves only that request, even for
  lease or standing policies; reusable grants require a verifiable passkey
  assertion. Accepted approval does not guarantee execution succeeded.
  Wrong guesses are audited as `:request/refused` with reason `bad-passphrase`,
  never with the typed value. Five consecutive wrong guesses across all requests
  lock terminal approval for 15 minutes. Strikes and the lock survive a broker
  restart. A correct terminal passphrase or the end of the lock resets the
  count; passkey approval still works throughout.

### Reusable approvals and ending them early

At approval, choose **Once**, **1 day**, **30 days**, **1 year** (365 days),
or **Until I end it**, within the site's configured maximum. A custom lease
cap is also offered at its exact configured length. A lease starts at
approval, and broker downtime counts. Existing approvals keep their original
expiry across upgrade. While a reusable approval lasts, **any process running
as the agent user can use it**.

Open **Approved** (`/approved`) to see what is still allowed, time left, and
how many uses the broker admitted today (UTC). Counts are tracked from this
version onward. To revoke an approval, select **End**, then **End it**. This
revokes only that approval, closes broker-managed sign-ins, and cuts streams
using it. It does not recall credentials already handed off as site sessions
or undo an upstream action. End handed-off sessions at the destination site.

**Anyone who can reach the approval pages can see the lists and end an
approval, without a passkey. Only a registered passkey can approve on these
pages.** Restrict access to the approval origin. To invalidate all grants
signed by one passkey, revoke the key with `sudo isaac-vault revoke-key ID`.
Policy changes still require a restart and fresh approval for the changed
policy; they do not delete old grants. Do not restore an old policy while an
old grant might still be valid unless you want it to be usable again.

### Isaac client module

Install the `isaac.vault` module from Isaac's catalog, or declare its coordinate
with `:deps/root "modules/isaac.vault"` and a reviewed landed Git SHA. Use
`isaac-agent` v0.1.111 or newer for the approval source contract. In Isaac's
config, set `:vault {:approval-origin "https://approve.example:8443"}` to your
actual tailnet approval origin. `isaac approvals` lists the broker-written
summaries under `vault`. When Isaac approval notifications are enabled, the
vault supplies the message, and Isaac links to the request at the configured
approval origin. A repeat of the same action and site (and the same checkout
maximum) is quiet while the earlier notification is waiting, until an hour
has passed since an unanswered notification, or for an hour after a denial.
An approval lets the oldest waiting repeat notify. Quiet requests still
appear in **Waiting** and can be approved or denied there. The approval relay
accepts WebAuthn assertion JSON, **not** the terminal passphrase.
`isaac vault approve REQ-ID` runs the installed
terminal command on the same host; Isaac's remote CLI cannot run it. For the
agent, allow `:vault/request`, `:vault/status`, `:vault/session`, and/or `:vault/call` in
the crew's tool policy to expose the corresponding tools. These tools cannot approve.
`vault__request` accepts an optional `length`: `once`, `1 day`, `30 days`,
`1 year` or `until ended`. Omit it to request the site maximum. The tool
forwards the caller crew’s name, not the session. For a pending request,
`vault__request` returns an `approve` link alongside the request ID when an
exact HTTPS approval origin is configured. To override the socket path,
set `:socket-path` in their respective entries under `:tools` in Isaac's config.

Pass the approved login's `s-…` handle to `vault__session` within five minutes
of approval. Start with `{"id":"s-…","op":"look"}`. It returns the current
address, headings, page text and numbered controls. Use `click` to press a
button or follow a link, `type` for ordinary text, and `fill` with `username`,
`password` or `one-time-code` to have the vault fill one field. For example,
`{"id":"s-…","op":"fill","on":"Password","with":"password"}`. `on` can be
an unambiguous label or a number from the most recent `look`. Look again after
a page change. No scripts, developer tools, screenshots or downloads are
available through this tool. If the reply lists `blocked` origins, tell your
person; only they should decide whether to trust an additional destination.

When signed in, call `finish` and load the returned path as Playwright
`storageState` in a new browser context, then open the returned address. If
`finish` says `not signed in`, continue in the vault browser. A successful
handover closes it. `vault__status` then reports `sign-in finished` without a
handle; it also reports `sign-in expired` or `sign-in closed` when applicable. The file is owned by the agent user and created with mode
`0600`; the tool never returns the file contents. Treat the file as a
credential: do not read it into the model, log it, or commit it. Remove it once
loaded. All processes running as the agent user can use the session, and
neither the broker lease nor key revocation ends it at the site.

## Run without the installer

Use `clojure -M:broker serve "$VAULT_CONFIG"`, with an operator-supplied EDN file
outside the repository, in a broker-owned mode-0700 directory. The config, MAC
key, and token files must each be mode 0600. Deploy as a separate user from the
agent, provision a read-only 1Password service account, and keep the configured
executor code and SDK installation inaccessible for writes by the agent.

| Key | Value |
| --- | --- |
| `:name` | Optional vault display name (plain text, up to 40 characters; defaults to `Isaac`). |
| `:approval-origin` | Exact serialized HTTPS approval origin, including any non-default port, without a path or trailing slash. |
| `:socket-path`, `:socket-group`, `:agent-user` | Dedicated Unix socket path, optional group for the agent, and expected peer account name. The socket parent must be broker-owned and not writable by the group or others. Provision group traversal to the socket but not the DB. Remove a stale socket explicitly after confirming the broker is stopped. |
| `:client-port` | TCP port on loopback. Configure the approval relay to terminate TLS at the exact approval origin. |
| `:max-pending`, `:per-action-per-minute` | Positive integers. Defaults: 10 pending requests total and five admitted requests of each action across all sites in a rolling minute. Expired requests do not fill the pending cap. |
| `:terminal-socket-path`, `:admin-socket-path`, `:approver-user` | Optional local terminal fallback. Keep the admin socket root-only; provision terminal socket access only for root and the distinct operator account. The existing macOS installer handles these paths and ACLs for new installations. |
| `:db-path` | SQLite file in a broker-owned mode-0700 directory. |
| `:mac-key-file`, `:token-file` | Paths to the persistent unpadded base64url-encoded 32-byte MAC key and the read-only service account token. |
| `:credentials` | Vector of preregistered `{:id … :label … :user-handle … :cose …}` maps. Byte values are unpadded base64url. |
| `:policy` | Map keyed by `[action site]` strings. Each value has `:tier`, `:pin` (exact HTTPS origin), and `:ref` (vault alias). The tier is the maximum: `:per-use` allows only once; `:lease` requires `:lease-seconds` from 1 to 31,536,000 seconds (365 days); `:standing` allows all choices. Checkout accepts only `:per-use`. |
| `:onepassword` | Map with absolute `:node-path`, `:script-path` (SDK sidecar) and `:references` (each alias maps field keywords to `op://` references). |
| `:browser` | Playwright configuration below. Mutually exclusive with `:executor-factory`. |
| `:executor-factory` | Alternative trusted, zero-argument Clojure factory symbol returning the executor's `:navigate!`, `:perform!` (traditional executor) or `:guide!` (guided sign-in), and optional `:close!` functions. |

### Diagnose a 1Password read failure

With the default launchd setup, read the private operator log at
`/private/var/db/isaac-vault/broker.stderr` as an authorized operator. When
running `isaac-vault serve` directly, the log is on the broker's stderr;
keep it out of agent-accessible files or consoles. Each
`onepassword/read-failed` JSON line contains a timestamp (`time`), the broker
request ID (`request-id`), the configured field kind (`field`), `attempt` (1 or
2), and a fixed `category`. Use the request ID to correlate with the separate
audit log. A later successful retry does not erase the first failure.

| Category | Meaning |
| --- | --- |
| `timeout` | The sidecar reached its read deadline or reported a recognized transport timeout. |
| `refused` | The SDK identified expired or refused authorization. |
| `rate-limited` | The SDK identified a service rate limit. |
| `network` | A recognized transport or name-resolution error. |
| `not-found` | The requested field, section, item or vault could not be found. |
| `no-value` | The field was empty or did not provide a usable value (including a code the SDK could not generate). |
| `adapter-failed` | The broker could not read its token or get a usable reply from the sidecar. |
| `other` | The SDK or private-pipe reply did not identify a recognized category. |

Only `timeout`, `network`, `rate-limited`, and `other` get one retry, after
200 ms and within the remaining sign-in time. A code is read afresh. This
retries the read, not the browser operation. If the read still fails, the
agent sees only `the vault could not read that value; try again`, distinct
from an unsuitable target or page.

### Configure API calls

In the **broker's private config**, add a `"call"` policy for a site label
and a vault alias with a `:key` field. The agent's config never contains the
key or its reference. A broker with only call policies does not need a
browser or an executor factory.

```clojure
{:policy {["call" "orchard"] {:tier :lease :lease-seconds 900
                              :pin "https://orchard.example" :ref "orchard-api"
                              :header "Authorization" :prefix "Bearer "
                              :allowed-calls [["PATCH" "/v1/harvest"]]
                              :calls-per-minute 60}}
 :onepassword {:node-path "/trusted/node"
               :script-path "/trusted/onepassword/read.mjs"
               :references {"orchard-api" {:key "op://vault/orchard/api-key"}}}}
```

`:pin` is the exact verified HTTPS origin without a path or trailing slash.
`:header` is the credential header; `:prefix` is optional. A method must be
uppercase and the path must start with one `/`. Rules match the exact raw
path, including case and escapes, without the query. Omit `:allowed-calls`
to allow every valid call to that origin; `[]` allows none. Prefer a short
list and a least-privilege key. Invalid settings prevent broker startup.

Use `vault__call` with, for example,
`{"site":"orchard","method":"PATCH","path":"/v1/harvest?id=7","body":{"done":true}}`.
`body` may be JSON text, an object, or an array; omit it or send `null` or a
blank string for no body. The vault sets the credential header, `Accept`,
and the JSON content type; the agent cannot supply headers. For advance
approval, use `vault__request` with `{"action":"call","site":"orchard"}`.
Without approval, `vault__call` does not send anything. It returns a pending
ID and the same approval link on repeated requests (with an approval origin
configured). Approving never sends a call. Submit it again after approval.

The reply projects only `code`, `content-type`, and a UTF-8 `body` (or `null`
for unavailable/non-text data), plus `truncated: true` if the text was cut at
8 KiB. Redirect status comes back as-is; `Location` and `Set-Cookie` are
never returned or acted on. Recognized forms of the key are blanked. The
broker does not retry calls. If it reports `call may have gone through`,
check the destination before calling again. A response byte limit does not
make any instructions in the response trusted.

Per-use grants cover one call, lease grants expire at the configured time,
and standing grants last until revoked. Terminal approval covers only one
call before the original request expires. Removing or editing the call
policy and restarting requires fresh approval for new calls. Revoking a
passkey or grant stops new sends; for a compromised API key, revoke the key
at the destination and remove its vault reference. While a grant is valid,
any process running as the agent user can make its allowed calls. The site
can still disclose the key in a form the scrubber does not recognize.

The broker keeps successfully read fields in memory for at most one hour
from the read, without extending the hour on reuse. One-time codes are always
read afresh. A site's HTTP 401 drops the key and is returned without retrying
the call; the next authorized call reads the key again. See the
[threat model](THREAT_MODEL.md) for other eviction rules and
memory limits.

Calls are limited to a 4 KiB target and a 32 KiB JSON body (also within the
64 KiB socket frame), four in flight across the broker, and 60 per minute
per site by default (`:calls-per-minute` sets a different positive limit).
That rate limit is separate from requests for approval. The broker budgets
20 seconds for a vault read and eight seconds for the HTTPS exchange.
The audit records the site, method, raw path without query, and response
code if available. It never records headers, bodies, queries, or keys.

### Give a same-host program a local address

Add `:local-address {:port 9460 :passes {"batch" "<SHA-256 hex>"}}` to the
broker's private config and restart the broker. Omit `:local-address` to
leave the listener off. Make a fresh pass with `openssl rand -hex 32` (256
random bits). To get the config value, run `printf '%s' "$pass" | openssl dgst
-sha256` with the pass in an unexported shell variable; copy only the hex
digest. Supply the original pass only through the program's private credential
mechanism. Never paste it into a command line, shell history, a URL or a log.
To withdraw a pass, remove its entry and restart.

Configure the program's base URL as `http://127.0.0.1:9460/orchard` for site
`orchard`; the program appends the service path and query normally. Send the
pass as `Authorization: Bearer …` or as the bare value of the site's custom
key header. Use exactly one. The pass is not the site's key, is not sent as a
header to the site, and cannot authenticate on the Unix agent socket. The
listener is IPv4 loopback only and does **not** check the OS user. Any process
that can read the pass can make allowed calls while approval lasts. Do not put
this listener behind a relay or expose it to another host.

Local streaming requires a site's explicit `:allowed-calls`. It uses the same
approval and per-site rate limit as `vault__call`. A `403` with `approval
needed` and a request `id` means nothing was sent; submit again yourself after
approval. The approval page shows the configured pass name under “Asked by”;
this label is informational and does not change what the approval covers.
`401` means the pass was missing or wrong; repeated failures get `429`.
`503` means the stream slots or shared upload budget are exhausted; no request
was sent. The listener rejects browser `Origin` requests, nonlocal `Host`
values, and ambiguous framing. It ignores a single `Upgrade: h2c` offer
(case-insensitive), such as the one Java's default HTTP client sends, and
responds in HTTP/1.1 without switching protocols. Other upgrade requests are
refused. It forwards `Content-Type`, `Accept`, and only optional headers named
under the site's `:forward-headers` vector (for example `["X-Format-Version"]`).
Caller-supplied `Upgrade`, `Connection`, `HTTP2-Settings`, headers named by
`Connection`, and cookies are never forwarded, so the site cannot act on the
caller's upgrade offer. Response headers are limited to `Content-Type` and
`Retry-After`, apart from the listener's own HTTP framing.

Answers are streamed without a size cap; known forms of the key are blanked
across chunk boundaries. The service must respond without content compression.
The entire request head must arrive within five seconds. Uploads are capped at
32 MiB each and share a 128 MiB staging budget. The silence and total limits
are five minutes and one hour, respectively, with up to 32 simultaneous local
calls in addition to four agent calls. Request and response data (including
prompts and answers) pass through memory.
The broker does not follow redirects or resend a request. A `502` or a cut
stream does not establish whether the service acted. On caller disconnect,
revocation, expiry or broker shutdown, an in-progress answer is cut rather
than terminated as a successful response. A remembered service key expiring
or being rejected retires its upstream connections for new requests, without
interrupting answers that are still approved. The witnessed audit records time,
site, method, path without query, code, bytes and the configured pass name,
not the pass, key, bodies, or headers.

### Configure a browser login

A site's `:policy` entry pins the exact HTTPS origin and selects a vault alias.
The browser config is keyed by that entry's site label. Only a starting path
is needed. Optional `:origins` lists exact additional trusted HTTPS origins:
the browser may navigate there and the proxy does not filter their request
contents. Credentials can only be filled on the primary `:pin`, and native
forms containing a fill cannot submit to a different origin. For example:

```clojure
{:policy {["login" "logbook"] {:tier :lease :lease-seconds 900
                               :pin "https://logbook.example" :ref "logbook"}}
 :onepassword {:node-path "/trusted/node"
               :script-path "/trusted/onepassword/read.mjs"
               :references {"logbook" {:username "op://vault/logbook/username"
                                       :password "op://vault/logbook/password"
                                       :one-time-code "op://vault/logbook/otp-field"}}}
 :browser {:node-path "/trusted/node"
           :script-path "/trusted/playwright/browser.mjs"
           :sites {"logbook" {:path "/sign-in"}}}}
```

Delete `:credentials`, `:one-time-code`, and `:success` under `:browser :sites`
from older configs. Keep `:one-time-code` in the **vault reference** if the site
uses it. At each code fill, the broker asks 1Password for the current code
(`?attribute=otp`), never the seed. Normal forms and script-submitted forms are
supported; the vault checks the top page, field document and form destination
before each fill. Supporting resources can load from unlisted public HTTPS
origins before and after a fill. The local HTTPS proxy inspects outgoing
URLs, headers, bodies and WebSocket messages; after a password or code fill,
it refuses an unlisted request carrying a recognized representation or one
it cannot inspect. The proxy verifies upstream TLS independently and connects
only to checked DNS answers. Private, loopback and link-local addresses are
refused except on the exact primary origin when it initially resolves there.
Leaving the listed origins in the top page still closes the browser. The site
and the scripts it runs can read entered values; the proxy cannot reliably
recognize a password or code that those scripts disguise or split.
Destination passkeys, push approval, CAPTCHA, and checkout are not supported
by this executor.

`finish` uses a conservative heuristic, not site-specific proof: it waits for
visible editable password and recognizable sign-in code fields to be gone
and requires a secure host-only cookie or local storage for the pin. It refuses
an export containing a recognized password or whole code token, but permits a
remembered username. `look` still blanks all vault-filled values, ignoring
case and recognizing common URL, HTML, base64 and single/double JSON escapes.
A filled field stays blanked even if its type changes.

The browser worker runs as the broker user with Chromium sandboxing enabled,
a new context and private home/temporary directory per login, and a cleared
environment apart from fixed browser settings. Use the broker's `0700` config
directory on a local disk; check that the agent cannot read it or modify the
installed browser, sidecar or dependencies. Use a wrapper with core dumps
disabled even when not using launchd. Run a separate staging proof before
using real credentials. See [the threat model](THREAT_MODEL.md) for residuals.

## APIs

* **Agent:** one newline-terminated JSON object per Unix socket connection,
  with one reply. Send `{"op":"request","action":"login","params":{"site":"SITE"}}`
  or `{"op":"status","id":"req-1"}`. Checkout additionally requires a positive
  integer `max` in whole dollars. Approved status includes a broker-generated
  result with a sign-in handle. Send `{"op":"look","id":"s-1"}`, then
  `click` with `on`, `type` with `on` and `with`, or `fill` with `on` and a vault
  field name in `with`. `{"op":"finish","id":"s-1"}` hands over
  `{"address":"https://site.example/home","session":{"cookies":[],"origins":[]}}`
  and closes the sign-in. Only secure host-only cookies for the pinned host and
  local storage for the exact pinned origin are exported. An expired or already
  used handle returns `{"error":"unknown session"}`. Ordinary messages are
  limited to 64 KiB, and only a session handover reply can reach 1 MiB.
  Replies can include a `blocked` array with HTTPS origins only, never paths
  or queries. `blockedDestinationRedacted: true` means an origin was withheld
  because it would itself expose a vault value.
* **Client:** `GET /pending`, `GET /challenge/{id}` for WebAuthn get options,
  `POST /approve/{id}` with the browser's assertion JSON, and `POST /deny/{id}`.
  `GET /` and `GET /approval/{id}` serve the waiting list and a pending request
  at the configured approval origin, with the same no-store and frame-blocking
  headers. `GET /activity` uses the same guard and shows the last seven local
  calendar days of activity, with repeated uses grouped and at most 200 lines.
  Activity shows site, action and device labels, never request or response details.
  Older audit entries that have no timestamp do not appear.
  `GET /devices` uses the same guard and lists active device labels and dates
  without credential IDs. `POST /devices/options` / `POST /devices/confirm`
  use single-use WebAuthn challenges separate from approval. The registration
  page is `GET /enroll`; `POST /register/options` / `POST /register` require a
  one-time code from setup, root recovery, or Devices. These POSTs require the
  exact approval Origin and Host. Device management and enrollment are not
  exposed through the local address or agent socket. Approval and execution are separate:
  an accepted assertion can still produce a failed agent action.
* **Audit:** collect daemon stdout in an independent append-only sink. Each
  committed event emits a JSON checkpoint with `seq` and `digest`. New events
  carry a broker-clock timestamp. A
  `:sign-in/look`, `:sign-in/click`, `:sign-in/type`, `:sign-in/fill` and
  `:sign-in/finish` record the session, request and site, with a scrubbed
  resolved field label where applicable. Look is recorded only once per
  sign-in. No typed text, vault value or session state is audited.
  `clojure -M:broker verify-audit "$VAULT_CONFIG" [SEQUENCE DIGEST]` verifies
  the SQLite chain against an optional independently witnessed checkpoint.
  It exits nonzero and identifies the first inconsistent entry when verification
  fails. Supply a checkpoint to detect valid-prefix truncation.

This repository is public by design. Never include real credentials, private
origins, ports, or installation paths in source, docs or git history.
