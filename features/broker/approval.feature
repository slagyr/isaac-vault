Feature: Approval — the agent asks, a registered key approves, the broker acts
  An agent asks the broker for a named action over the agent socket and
  gets back a request id. It never gets back a secret. A human approves
  over the client API with a WebAuthn assertion from a registered key.
  The challenge the key signs covers the request exactly as the broker
  stored it: action, params, nonce, expiry and approval origin. Change
  any of them and the signature no longer counts. Once approved, the
  broker runs the action itself. The agent sees only a status line and
  an opaque session handle.

  The transport is untrusted, so only the assertion counts. Approval
  must come from the configured approval origin, port included. Every
  challenge works once. When the broker fills a secret, the browser's
  final origin, after redirects, must equal the secret's pinned origin.

  Fixtures: a fake vault, a fake browser that records fills, and
  software authenticators. "stella-phone" is registered; "mallory-laptop"
  is not. Secret values are chosen so a leak is easy to grep.

  Tracked by isaac-ajhc.

  Background:
    Given the broker clock is "2026-12-21T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref     | origin                  | username | password          |
      | staging | https://staging.example | gus      | marmalade-hunter2 |
      | amazon  | https://www.amazon.com  | gus      | pickled-walrus-77 |
    And the broker policy is:
      | action   | site    | tier     | lease |
      | login    | staging | standing |       |
      | login    | amazon  | lease    | 15m   |
      | checkout | amazon  | per-use  |       |
    And approver key "stella-phone" is registered
    And the broker is running

  @wip
  Scenario: a request waits for approval and returns no secret
    When the agent requests:
      | action | login  |
      | site   | amazon |
    Then the agent response is:
      | id     | req-1   |
      | status | pending |
    And no agent response contains "pickled-walrus-77"
    And the audit has entries:
      | event            | id    | action | site   |
      | :request/created | req-1 | login  | amazon |

  @wip
  Scenario: a registered key approves and the broker logs in on the pinned origin
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | approved                          |
      | result | logged in to amazon (session s-1) |
    And the browser filled:
      | origin                 | username |
      | https://www.amazon.com | gus      |
    And no agent response contains "pickled-walrus-77"
    And the audit has entries:
      | event             | id    | key          |
      | :request/approved | req-1 | stella-phone |
      | :action/executed  | req-1 |              |

  @wip
  Scenario: an unregistered key cannot approve
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    When key "mallory-laptop" approves "req-1"
    Then the client response is "refused"
    And the status of "req-1" is:
      | status | pending |
    And the browser filled nothing
    And the audit has entries:
      | event            | id    | reason      |
      | :request/refused | req-1 | unknown-key |

  @wip
  Scenario: an assertion signed over swapped params is refused
    Given the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |
    When key "stella-phone" approves "req-1" signed over:
      | action | checkout |
      | site   | amazon   |
      | max    | 500      |
    Then the client response is "refused"
    And the status of "req-1" is:
      | status | pending |
    And the audit has entries:
      | event            | id    | reason        |
      | :request/refused | req-1 | bad-challenge |

  @wip
  Scenario: an assertion from another origin on the same host is refused
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    When key "stella-phone" approves "req-1" from origin "https://approve.example"
    Then the client response is "refused"
    And the status of "req-1" is:
      | status | pending |
    And the audit has entries:
      | event            | id    | reason     |
      | :request/refused | req-1 | bad-origin |

  @wip
  Scenario: an assertion replayed onto another request is refused
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |
    And key "stella-phone" approved "req-1"
    When the assertion for "req-1" is replayed on "req-2"
    Then the client response is "refused"
    And the status of "req-2" is:
      | status | pending |

  @wip
  Scenario: an approval after the request expired is refused
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    And the broker clock is "2026-12-21T12:06:00Z"
    When key "stella-phone" approves "req-1"
    Then the client response is "refused"
    And the status of "req-1" is:
      | status | expired |

  @wip
  Scenario: a redirect to another origin stops the fill
    Given the browser redirects "https://www.amazon.com" to "https://amazon.example-login.net"
    And the agent requested:
      | action | login  |
      | site   | amazon |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | failed          |
      | result | origin mismatch |
    And the browser filled nothing
    And the audit has entries:
      | event          | id    | reason          |
      | :action/failed | req-1 | origin-mismatch |

  @wip
  Scenario: an unknown action is rejected with a fixed error
    When the agent requests:
      | action | export-all-passwords |
      | site   | amazon               |
    Then the agent response is:
      | error | unknown action |
    And no request is pending

  @wip
  Scenario: the pending list shows the broker's own summary
    Given the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |
    When the client lists pending requests
    Then the client response has:
      | id    | summary                         | expires              |
      | req-1 | checkout on amazon, at most $50 | 2026-12-21T12:05:00Z |
