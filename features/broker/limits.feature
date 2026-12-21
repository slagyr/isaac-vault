Feature: Limits — a flooding agent cannot wear the approver down
  A compromised agent can ask for approvals as often as it likes, hoping
  a tired human taps "approve" on the wrong one. The broker caps how many
  requests may wait at once and how fast one action may be asked for.
  Refusals are fixed strings and are audited; the approver never sees
  the extra requests.

  Tracked by isaac-mr6o.

  Background:
    Given the broker clock is "2026-12-21T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref    | origin                 | username | password          |
      | amazon | https://www.amazon.com | gus      | pickled-walrus-77 |
    And the broker policy is:
      | action   | site   | tier    | lease |
      | login    | amazon | lease   | 15m   |
      | checkout | amazon | per-use |       |
    And the broker limits are:
      | max-pending | per-action-per-minute |
      | 2           | 3                     |
    And approver key "stella-phone" is registered
    And the broker is running

  @wip
  Scenario: a request past the pending cap is refused and never shown
    Given the agent requested:
      | action | login  |
      | site   | amazon |
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 10       |
    When the agent requests:
      | action | checkout |
      | site   | amazon   |
      | max    | 20       |
    Then the agent response is:
      | error | too many pending |
    And the audit has entries:
      | event              | reason      |
      | :request/throttled | pending-cap |

  @wip
  Scenario: one action asked for too fast is rate limited
    Given the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 10       |
    And key "stella-phone" denied "req-1"
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 20       |
    And key "stella-phone" denied "req-2"
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 25       |
    And key "stella-phone" denied "req-3"
    When the agent requests:
      | action | checkout |
      | site   | amazon   |
      | max    | 30       |
    Then the agent response is:
      | error | rate limited |
    And the audit has entries:
      | event              | reason     |
      | :request/throttled | rate-limit |

  @wip
  Scenario: the rate limit resets after a minute
    Given the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 10       |
    And key "stella-phone" denied "req-1"
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 20       |
    And key "stella-phone" denied "req-2"
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 25       |
    And key "stella-phone" denied "req-3"
    And the broker clock is "2026-12-21T12:01:01Z"
    When the agent requests:
      | action | checkout |
      | site   | amazon   |
      | max    | 30       |
    Then the agent response is:
      | id     | req-4   |
      | status | pending |
