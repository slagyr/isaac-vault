Feature: Cache — a secret is read from 1Password once an hour
  The vault keeps a secret it has read in its own memory for an hour, so
  that a busy site does not ask 1Password at every use. After the hour,
  or when the site no longer accepts it, the next use reads it again.

  Tracked by isaac-igis.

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
    And the agent requested:
      | action | call  |
      | site   | tasks |
    And key "stella-phone" approved "req-1"

  @wip
  Scenario: a key used again within the hour is not read again
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    And the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then 1Password was read 1 time for "tasks"

  @wip
  Scenario: an hour after it was read, the key is read again, however often it was used
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    And the broker clock is "2026-12-31T12:50:00Z"
    And the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    And the broker clock is "2026-12-31T13:00:01Z"
    And the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then 1Password was read 2 times for "tasks"

  @wip
  Scenario: a key the site no longer accepts is read again for the next call
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    And the key for "tasks" was replaced with "apricot-hunter3"
    And the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then the agent response is:
      | code | 401 |
    When the agent calls "tasks":
      | method | path            | body              |
      | PATCH  | /api/tasks?id=7 | {"status":"done"} |
    Then the agent response is:
      | code | 200 |
