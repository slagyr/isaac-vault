Feature: Grants — approvals the broker remembers, by tier
  An approved request becomes a grant. The tier comes from broker
  policy, never from the agent. A standing grant covers its action until
  someone revokes it. A lease covers its action until an absolute expiry,
  and broker downtime counts against it. A per-use grant is spent by
  exactly one execution.

  Grants live in the broker's own SQLite store. Each one keeps the
  assertion that created it, and the broker checks that assertion again
  against the registered key before every use. A row written by anyone
  but the broker is worth nothing. The audit log is append-only and
  hash-chained, so editing or truncating it shows up.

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
  Scenario: a standing grant approves later requests without asking
    Given the agent requested:
      | action | login   |
      | site   | staging |
    And key "stella-phone" approved "req-1"
    When the agent requests:
      | action | login   |
      | site   | staging |
    Then the agent response is:
      | id     | req-2    |
      | status | approved |

  @wip
  Scenario: a lease survives a broker restart
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    And key "stella-phone" approved "req-1"
    And the broker is restarted
    And the broker clock is "2026-12-21T12:10:00Z"
    When the agent requests:
      | action | login  |
      | site   | amazon |
    Then the agent response is:
      | id     | req-2    |
      | status | approved |

  @wip
  Scenario: a lease ends at its absolute expiry, downtime included
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    And key "stella-phone" approved "req-1"
    And the broker is stopped
    And the broker clock is "2026-12-21T12:16:00Z"
    And the broker is running
    When the agent requests:
      | action | login  |
      | site   | amazon |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |

  @wip
  Scenario: a per-use grant is spent by one execution
    Given the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |
    And key "stella-phone" approved "req-1"
    When the agent requests:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |

  @wip
  Scenario: a per-use approval executes once even when run twice at once
    Given the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |
    When key "stella-phone" approves "req-1" twice at once
    Then the browser checked out 1 time
    And the audit has 1 entries matching ":action/executed"

  @wip
  Scenario: a grant row the broker did not write is ignored
    Given the grant store has a row written outside the broker:
      | action | site   | tier  | expires_at           |
      | login  | amazon | lease | 2026-12-31T00:00:00Z |
    When the agent requests:
      | action | login  |
      | site   | amazon |
    Then the agent response is:
      | id     | req-1   |
      | status | pending |
    And the audit has entries:
      | event          | reason        |
      | :grant/invalid | bad-signature |

  @wip
  Scenario: a revoked grant no longer approves
    Given the agent requested:
      | action | login   |
      | site   | staging |
    And key "stella-phone" approved "req-1"
    And the grant for "req-1" is revoked
    When the agent requests:
      | action | login   |
      | site   | staging |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |

  @wip
  Scenario: an edited audit entry breaks the chain
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    And key "stella-phone" approved "req-1"
    And audit entry 1 is edited to:
      | site | staging |
    When the audit is verified
    Then the audit verification reports:
      | ok    | false |
      | entry | 1     |
