Feature: Calls — the vault adds the key, the agent never holds it
  An agent calls a configured site by name: a method, a path and a body.
  While a person's approval lasts, the vault adds the site's key, sends
  the call to the approved address and returns the answer. Without an
  approval nothing is sent, and the agent gets a link to pass on.

  Tracked by isaac-g1ig.

  Background:
    Given the broker clock is "2026-12-31T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref   | origin                         | key               |
      | tasks | https://tasks.marigold.example | marmalade-hunter2 |
    And the broker policy is:
      | action | site  | tier  | lease |
      | call   | tasks | lease | 30d   |
    And these practice APIs accept:
      | origin                         | header    | key               |
      | https://tasks.marigold.example | x-api-key | marmalade-hunter2 |
    And site "tasks" allows only these calls:
      | method | path       |
      | PATCH  | /api/tasks |
    And approver key "stella-phone" is registered
    And the broker is running

  @wip
  Scenario: without an approval nothing is sent, and a person is asked
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then the agent response is:
      | id     | req-1   |
      | status | pending |
    And practice API "https://tasks.marigold.example" received 0 calls

  @wip
  Scenario: once approved, the vault adds the key and returns the answer
    Given the agent requested:
      | action | call  |
      | site   | tasks |
    And key "stella-phone" approved "req-1"
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then the agent response is:
      | code | 200                        |
      | body | {"id":7,"status":"done"}   |
    And no agent response contains "marmalade-hunter2"

  @wip
  Scenario: a call outside the site's list is refused and not sent
    Given the agent requested:
      | action | call  |
      | site   | tasks |
    And key "stella-phone" approved "req-1"
    When the agent calls "tasks":
      | method | path            | body |
      | DELETE | /api/tasks?id=7 |      |
    Then the agent response is:
      | error | call not allowed |
    And practice API "https://tasks.marigold.example" received 0 calls

  @wip
  Scenario: the key does not follow a redirect to another address
    Given practice API "https://tasks.marigold.example" redirects to "https://elsewhere.example"
    And the agent requested:
      | action | call  |
      | site   | tasks |
    And key "stella-phone" approved "req-1"
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then the agent response is:
      | code | 302 |
    And practice API "https://elsewhere.example" received 0 calls

  @wip
  Scenario: an answer that repeats the key comes back without it
    Given practice API "https://tasks.marigold.example" repeats the key in its answer
    And the agent requested:
      | action | call  |
      | site   | tasks |
    And key "stella-phone" approved "req-1"
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then no agent response contains "marmalade-hunter2"

  @wip
  Scenario: when the approval ends, calls stop until a person approves again
    Given the agent requested:
      | action | call  |
      | site   | tasks |
    And key "stella-phone" approved "req-1"
    And the broker clock is "2027-01-30T12:00:01Z"
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |
    And practice API "https://tasks.marigold.example" received 0 calls
