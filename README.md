# isaac-vault

A broker that lets Isaac agents request named actions without the model seeing
a secret. A human approves with a passkey or at a trusted terminal, and the broker runs the action with
credentials read from 1Password. See [the threat model](THREAT_MODEL.md) for
trust boundaries and work required before a production deployment.

## Develop

With Java 21+, Clojure CLI, Babashka and Gitleaks installed:

```sh
bb hooks:install
bb ci
```

The features use real SQLite and signed software passkeys with fake vault and
browser adapters. The 1Password sidecar requires Node.js and the dependencies
pinned in `adapters/onepassword/package-lock.json`. Install them with
`npm ci --ignore-scripts` in that directory. Live 1Password and a real browser
are not exercised in CI.

## Install on macOS (operator only)

Do not run setup from an Isaac session. Review and install a pinned copy of the
vault, its dependencies, the Node SDK sidecar, and the trusted executor on
root-owned, non-agent-writable paths. Package `src/` and `resources/` together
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
`:onepassword`, `:executor-factory`, `:approval-origin`, `:agent-user` and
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
   terminal-only code and register one passkey within five minutes. Never paste
   the code into a chat or URL. `sudo isaac-vault revoke-key ID` (credential ID
   or label) revokes the key from a root terminal. Revocation never reopens
   first enrollment; a lost key requires an operator-managed recovery.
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

## Approve a request

* On a phone connected to the tailnet, open `/approval/REQ-ID` at the exact
  configured HTTPS origin. Confirm the broker's action and parameters, then tap
  **Approve with passkey**. Only the broker's own content may be served there.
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

### Isaac client module

Install the `isaac.vault` module from Isaac's catalog, or declare its coordinate
with `:deps/root "modules/isaac.vault"` and a reviewed landed Git SHA. Use
`isaac-agent` v0.1.111 or newer for the approval source contract. In Isaac's
config, set `:vault {:approval-origin "https://approve.example:8443"}` to your
actual tailnet approval origin. `isaac approvals` lists the broker-written
summaries under `vault`; the approval relay accepts WebAuthn assertion JSON,
**not** the terminal passphrase. `isaac vault approve REQ-ID` runs the installed
terminal command on the same host; Isaac's remote CLI cannot run it. For the
agent, allow `:vault/request` and `:vault/status` in the crew's tool policy to
expose `vault__request` and `vault__status`. These tools use only the agent
socket; neither can approve. To override the socket path, set `:socket-path`
in the `:vault__request` and `:vault__status` entries under `:tools` in Isaac's
config.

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
| `:executor-factory` | A trusted, zero-argument Clojure factory symbol on the broker's classpath. It returns `:navigate!`, `:perform!` and optionally `:close!`. No default browser is available. |

The executor receives the pinned origin and immutable job on navigation and
returns a context with the browser's actual `:origin`. The broker checks that
origin before reading a credential. At fill time the executor must also check
the actual destination frame, guard further navigations, and enforce checkout
limits. It associates the broker-supplied handle with its private context. No
executor response, secret, page output, or cookie is part of the agent result.

## APIs

* **Agent:** one newline-terminated JSON object per Unix socket connection,
  with one reply. Send `{"op":"request","action":"login","params":{"site":"SITE"}}`
  or `{"op":"status","id":"req-1"}`. Checkout additionally requires a positive
  integer `max` in whole dollars. Approved status includes a broker-generated
  result with an opaque session handle; the API does not redeem handles.
* **Client:** `GET /pending`, `GET /challenge/{id}` for WebAuthn get options,
  `POST /approve/{id}` with the browser's assertion JSON, and `POST /deny/{id}`.
  `GET /approval/{id}` serves a pending request at the configured approval origin;
  expired or resolved requests no longer have an approval page.
  With setup enrollment enabled, `GET /enroll` serves the local bootstrap page
  and `POST /register/options` / `POST /register` require the one-time terminal
  code. Enrollment is never available on the agent socket. Approval and execution are separate:
  an accepted assertion can still produce a failed agent action.
* **Audit:** collect daemon stdout in an independent append-only sink. Each
  committed event emits a JSON checkpoint with `seq` and `digest`.
  `clojure -M:broker verify-audit "$VAULT_CONFIG" [SEQUENCE DIGEST]` verifies
  the SQLite chain against an optional independently witnessed checkpoint.
  It exits nonzero and identifies the first inconsistent entry when verification
  fails. Supply a checkpoint to detect valid-prefix truncation.

This repository is public by design. Never include real credentials, private
origins, ports, or installation paths in source, docs or git history.
