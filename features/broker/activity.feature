Feature: Activity — what was approved, denied, ended and used
  The Activity page tells the approver what happened in the last seven
  days, newest day first. It reads the vault's own log. Repeated uses of
  one thing on one day are one line with a count, so a busy key does not
  bury an approval. It names devices, sites and kinds of use. It never
  shows a username, a secret, or what was sent or fetched.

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

  @wip
  Scenario: a vault where nothing was decided says so
    When the client opens the page "/activity"
    Then the page status is 200
    And the page contains "Nothing has happened in the last seven days"

  @wip
  Scenario: an approval shows the site, the time and the device that gave it
    Given key "stella-phone" approved "req-1"
    When the client opens the page "/activity"
    Then the page contains "Approved"
    And the page contains "logbook"
    And the page contains "stella-phone"
    And the page contains "12:00"
    And the page does not contain "cordelia"
    And the page does not contain "marmalade-hunter2"

  @wip
  Scenario: a denial is shown
    Given key "stella-phone" denied "req-1"
    When the client opens the page "/activity"
    Then the page contains "Denied"

  @wip
  Scenario: an ended approval is shown
    Given key "stella-phone" approved "req-1"
    And the grant for "req-1" is revoked
    When the client opens the page "/activity"
    Then the page contains "Ended"

  @wip
  Scenario: repeated uses on one day are one line with a count
    Given key "stella-phone" approved "req-1"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And the agent requested:
      | action | login   |
      | site   | logbook |
    When the client opens the page "/activity"
    Then the page contains "Signed in"
    And the page contains "3 times"

  @wip
  Scenario: what happened more than seven days ago is not shown
    Given key "stella-phone" denied "req-1"
    And the broker clock is "2027-01-09T12:00:00Z"
    When the client opens the page "/activity"
    Then the page contains "Nothing has happened in the last seven days"
