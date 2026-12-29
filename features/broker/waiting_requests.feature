Feature: Waiting requests — the approver finds them, and can say no
  The approval origin's front page lists what is waiting, in the broker's
  own words, each with a link to its approval page. An agent's request
  answers with that link, so the agent can pass it on. The approval page
  has a Deny button; denying needs no passkey, because it only ever stops
  something.

  Tracked by isaac-ag7h.

  Background:
    Given the broker clock is "2026-12-29T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref     | origin                           | username | password          |
      | logbook | https://logbook.marigold.example | cordelia | marmalade-hunter2 |
    And the broker policy is:
      | action   | site    | tier    | lease |
      | login    | logbook | lease   | 15m   |
      | checkout | logbook | per-use |       |
    And approver key "stella-phone" is registered
    And the broker is running

  @wip
  Scenario: the list shows what is waiting and nothing that is finished
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    And the agent requested:
      | action | checkout |
      | site   | logbook  |
      | max    | 50       |
    And the agent requested:
      | action | checkout |
      | site   | logbook  |
      | max    | 75       |
    And key "stella-phone" denied "req-3"
    When the client opens the list of waiting requests
    Then the page status is 200
    And the page contains "log in to logbook"
    And the page contains "/approval/req-1"
    And the page contains "checkout on logbook, at most $50"
    And the page contains "/approval/req-2"
    And the page does not contain "req-3"

  @wip
  Scenario: an agent's request answers with the link to approve it
    When the agent asks through Isaac's vault tool:
      | action | login   |
      | site   | logbook |
    Then the tool answer has:
      | id      | req-1                                       |
      | status  | pending                                     |
      | approve | https://approve.example:8443/approval/req-1 |

  @wip
  Scenario: denying from the page ends the request and nothing runs
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    When the client denies "req-1" from the approval page
    Then the status of "req-1" is:
      | status | denied |
    And the browser filled nothing
    And the audit has entries:
      | event           | id    |
      | :request/denied | req-1 |
