# isaac-vault

A broker that lets Isaac agents request named actions without the model seeing
a secret. A human approves with a passkey or at a trusted terminal, and the broker runs the action with
credentials read from 1Password. See [the threat model](THREAT_MODEL.md) for
trust boundaries and work required before a production deployment.

## Develop

With Java 21+, Clojure CLI, Babashka, Gitleaks and Node.js 22 installed:

```sh
bb hooks:install
(cd adapters/playwright && npm ci --ignore-scripts &&
  PLAYWRIGHT_BROWSERS_PATH=0 ./node_modules/.bin/playwright install --only-shell chromium)
bb ci
```

The browser scenarios use real sandboxed headless Chromium with locally
intercepted practice pages, a fake vault, and signed software passkeys. They
do not contact live sites or 1Password. Playwright and its Chromium revision
are pinned together; GitHub CI installs Chromium's OS dependencies too.
Install the 1Password sidecar separately using `npm ci --ignore-scripts` in
`adapters/onepassword`.

## Install on macOS (operator only)

Do not run setup from an Isaac session. Review and install a pinned copy of the
vault, its dependencies, both Node sidecars and the pinned Chromium browser on
root-owned, non-agent-writable paths. Install Chromium under the Playwright
package using the command above as an unprivileged build user, then copy the
package and its browser together to the trusted install. Package `src/` and `resources/` together
in a jar; resolve `clojure -Spath` as a build user, and install the resulting
jars separately. Do not run the Clojure CLI or a package manager as root from
an agent checkout. Run the pinned JVM entry point via a root-owned command
named `isaac-vault` (install it at `/usr/local/bin/isaac-vault` to use the
Isaac CLI integration); e.g. an operator-written wrapper ending in:

```sh
ulimit -c 0 || exit 1
exec "$TRUSTED_JAVA" --enable-native-access=ALL-UNNAMED -cp "$TRUSTED_CP" clojure.main -m isaac.vault.main "$@"
```

In the installed wrapper use fixed, vetted paths, not caller-supplied values.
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

### Backup passkey and lost phone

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
continues to approve, and you can use `add-key` again to enroll a replacement.
Two keys can be active at once. Revocation never reopens first enrollment;
if no active key remains, `add-key` is unavailable and recovery requires an
operator. If the lost device had access to handed-off site sessions, revoke
those at the site as well.

## Approve a request

* On a phone connected to the tailnet, open `/` at the exact configured HTTPS
  approval origin. It lists only waiting requests, with broker-written summaries
  linking to `/approval/REQ-ID`. Confirm the action and parameters, then tap
  **Approve with passkey** or **Deny**. Denying needs no passkey and never runs
  the action. Only the broker's own content may be served there.
  Keep TLS termination on the dedicated Tailscale Serve port, preserve the
  original `Host` including the port, and never route this backend from Funnel.
* At a trusted local or SSH terminal on the broker host, run
  `isaac-vault approve REQ-ID` as the configured operator (or root). Check the
  broker summary at the masked prompt before typing the passphrase. Never put
  the passphrase in a command, environment variable, pipe, or chat. A terminal
  alone is not proof of human presence; keep both the operator's account and the
  passphrase out of the agent's reach. This approves only that request, even for
  lease or standing policies; reusable grants require a verifiable passkey
  assertion. Accepted approval does not guarantee execution succeeded.
  Wrong guesses are audited as `:request/refused` with reason `bad-passphrase`,
  never with the typed value. Five consecutive wrong guesses across all requests
  lock terminal approval for 15 minutes. Strikes and the lock survive a broker
  restart. A correct terminal passphrase or the end of the lock resets the
  count; passkey approval still works throughout.

### Isaac client module

Install the `isaac.vault` module from Isaac's catalog, or declare its coordinate
with `:deps/root "modules/isaac.vault"` and a reviewed landed Git SHA. Use
`isaac-agent` v0.1.111 or newer for the approval source contract. In Isaac's
config, set `:vault {:approval-origin "https://approve.example:8443"}` to your
actual tailnet approval origin. `isaac approvals` lists the broker-written
summaries under `vault`; the approval relay accepts WebAuthn assertion JSON,
**not** the terminal passphrase. `isaac vault approve REQ-ID` runs the installed
terminal command on the same host; Isaac's remote CLI cannot run it. For the
agent, allow `:vault/request`, `:vault/status`, and `:vault/session` in the
crew's tool policy to expose `vault__request`, `vault__status`, and
`vault__session`. These tools cannot approve. For a pending request,
`vault__request` returns an `approve` link alongside the request ID when an
exact HTTPS approval origin is configured. To override the socket path,
set `:socket-path` in their respective entries under `:tools` in Isaac's config.

Pass the approved login's `s-…` handle to `vault__session` within five minutes.
Load the returned path as Playwright `storageState` in a new browser context.
The file is owned by the agent user and created with mode `0600`; the tool
returns only status and path. Treat the file as a credential: do not read it
into the model, log it, or commit it. Remove it once loaded. All processes
running as the agent user can use the session, and neither the broker lease
nor key revocation ends it at the site.

## Run without the installer

Use `clojure -M:broker serve "$VAULT_CONFIG"`, with an operator-supplied EDN file
outside the repository, in a broker-owned mode-0700 directory. The config, MAC
key, and token files must each be mode 0600. Deploy as a separate user from the
agent, provision a read-only 1Password service account, and keep the configured
executor code and SDK installation inaccessible for writes by the agent.

| Key | Value |
| --- | --- |
| `:approval-origin` | Exact serialized HTTPS approval origin, including any non-default port, without a path or trailing slash. |
| `:socket-path`, `:socket-group`, `:agent-user` | Dedicated Unix socket path, optional group for the agent, and expected peer account name. The socket parent must be broker-owned and not writable by the group or others. Provision group traversal to the socket but not the DB. Remove a stale socket explicitly after confirming the broker is stopped. |
| `:client-port` | TCP port on loopback. Configure the approval relay to terminate TLS at the exact approval origin. |
| `:max-pending`, `:per-action-per-minute` | Positive integers. Defaults: 10 pending requests total and five admitted requests of each action across all sites in a rolling minute. Expired requests do not fill the pending cap. |
| `:terminal-socket-path`, `:admin-socket-path`, `:approver-user` | Optional local terminal fallback. Keep the admin socket root-only; provision terminal socket access only for root and the distinct operator account. The existing macOS installer handles these paths and ACLs for new installations. |
| `:db-path` | SQLite file in a broker-owned mode-0700 directory. |
| `:mac-key-file`, `:token-file` | Paths to the persistent unpadded base64url-encoded 32-byte MAC key and the read-only service account token. |
| `:credentials` | Vector of preregistered `{:id … :label … :user-handle … :cose …}` maps. Byte values are unpadded base64url. |
| `:policy` | Map keyed by `[action site]` strings. Each value has `:tier`, `:pin` (exact HTTPS origin), and `:ref` (vault alias). `:lease` additionally requires `:lease-seconds`; checkout accepts only `:per-use`. |
| `:onepassword` | Map with absolute `:node-path`, `:script-path` (SDK sidecar) and `:references` (each alias maps field keywords to `op://` references). |
| `:browser` | Playwright configuration below. Mutually exclusive with `:executor-factory`. |
| `:executor-factory` | Alternative trusted, zero-argument Clojure factory symbol returning the executor's `:navigate!`, `:perform!` and optional `:close!` functions. |

### Configure a browser login

A site's `:policy` entry pins the exact HTTPS origin and selects a vault alias.
The browser config is keyed by that entry's site label. For example (paths and
selectors are illustrative):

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
           :sites {"logbook" {:path "/sign-in"
                              :credentials {:username "#username" :password "#password" :submit "#continue"}
                              :one-time-code {:code "#code" :submit "#verify"}
                              :success "#signed-in"}}}}
```

Use CSS selectors and a visible success element in the top page that appears
only after login. Each stage must be a same-origin HTML POST form with named
inputs and a submit control; keep login and proof on the pinned HTTPS origin.
`:one-time-code` is optional; omit the stage and field for sites that do not
need it. The adapter requests `?attribute=otp` from 1Password to obtain the
current code (never the seed), after checking the second form and immediately
before filling it. WebAuthn at the destination, SMS codes, cross-origin SSO,
and checkout are not supported by this executor. Only configure trusted sites.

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
  result with a session handle. `{"op":"session","id":"s-1"}` redeems an
  approved browser login at most once, returning `{"session":{"cookies":[],"origins":[]}}`
  with the actual site state. Only secure host-only cookies for the pinned host
  and local storage for the exact pinned origin are exported; an expired or
  already used handle returns `{"error":"unknown session"}`. Passwords and
  codes are not part of the API.
* **Client:** `GET /pending`, `GET /challenge/{id}` for WebAuthn get options,
  `POST /approve/{id}` with the browser's assertion JSON, and `POST /deny/{id}`.
  `GET /` and `GET /approval/{id}` serve the waiting list and a pending request
  at the configured approval origin, with the same no-store and frame-blocking
  headers. Expired or resolved requests no longer have an approval page.
  With setup enrollment enabled, `GET /enroll` serves the passkey enrollment
  page and `POST /register/options` / `POST /register` require the one-time
  code from setup or `add-key`. Only the peer-checked root admin socket
  accepts backup code issuance; the agent socket never accepts enrollment
  operations. Approval and execution are separate:
  an accepted assertion can still produce a failed agent action.
* **Audit:** collect daemon stdout in an independent append-only sink. Each
  committed event emits a JSON checkpoint with `seq` and `digest`. A
  `:session/collected` event records the request ID and site, not session state.
  `clojure -M:broker verify-audit "$VAULT_CONFIG" [SEQUENCE DIGEST]` verifies
  the SQLite chain against an optional independently witnessed checkpoint.
  It exits nonzero and identifies the first inconsistent entry when verification
  fails. Supply a checkpoint to detect valid-prefix truncation.

This repository is public by design. Never include real credentials, private
origins, ports, or installation paths in source, docs or git history.
