# isaac-vault

A broker that lets Isaac agents request named actions without the model seeing
a secret. A human approves with a passkey, and the broker runs the action with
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

## Run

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
  No registration from either API. Approval and execution are separate:
  an accepted assertion can still produce a failed agent action.
* **Audit:** collect daemon stdout in an independent append-only sink. Each
  committed event emits a JSON checkpoint with `seq` and `digest`.
  `clojure -M:broker verify-audit "$VAULT_CONFIG" [SEQUENCE DIGEST]` verifies
  the SQLite chain against an optional independently witnessed checkpoint.
  It exits nonzero and identifies the first inconsistent entry when verification
  fails. Supply a checkpoint to detect valid-prefix truncation.

This repository is public by design. Never include real credentials, private
origins, ports, or installation paths in source, docs or git history.
