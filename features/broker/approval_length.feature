@wip
Feature: Approval length — the approver chooses how long, and can end it
  A request says which crew asks and for how long. The approver may pick
  another length before approving, up to the longest the site's policy
  allows: once, 1 day, 30 days, 1 year, or until ended. The passkey signs
  the length it approves. The Approved page lists what the agents may
  use, and ends an approval without a passkey, because ending only ever
  stops something.

  The crew's name is what Isaac says it is. It informs the approver and
  decides nothing.

  Tracked by isaac-98eq.

  Background:
    Given the broker clock is "2027-01-01T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref     | origin                           | username | password          |
      | logbook | https://logbook.marigold.example | cordelia | marmalade-hunter2 |
    And the broker policy is:
      | action | site    | tier  | lease |
      | login  | logbook | lease | 30d   |
    And approver key "stella-phone" is registered
    And the broker is running
    And the agent requested:
      | action | login    |
      | site   | logbook  |
      | crew   | scrapper |
      | length | 30 days  |

  Scenario: the waiting list shows who asks, since when, for how long, and the time left
    Given the broker clock is "2027-01-01T12:01:00Z"
    When the client opens the list of waiting requests
    Then the page contains "logbook"
    And the page contains "scrapper asked 1 min ago"
    And the page contains "30 days"
    And the page contains "4 min left"

  Scenario: a shorter length than the site allows ends sooner
    When key "stella-phone" approves "req-1" for "1 day"
    And the broker clock is "2027-01-03T12:00:00Z"
    And the agent requests:
      | action | login   |
      | site   | logbook |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |

  Scenario: a longer length than the site allows is refused
    When key "stella-phone" approves "req-1" for "1 year"
    Then the client response is "refused"
    And the status of "req-1" is:
      | status | pending |
    And the browser filled nothing

  Scenario: the Approved page lists what the agents may use and the time left
    Given key "stella-phone" approved "req-1"
    And the broker clock is "2027-01-02T12:00:00Z"
    When the client opens the page "/approved"
    Then the page status is 200
    And the page contains "logbook"
    And the page contains "29 days left"
    And the page does not contain "marmalade-hunter2"

  Scenario: ending an approval makes the agent ask again
    Given key "stella-phone" approved "req-1"
    When the client ends the approval of "req-1"
    And the agent requests:
      | action | login   |
      | site   | logbook |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |
