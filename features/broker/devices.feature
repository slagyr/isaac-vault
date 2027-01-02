Feature: Devices — see which devices can approve, add one, and remove one
  A registered device lets in another: it names the new one and confirms
  with its passkey, and the vault shows a code that works once, for five
  minutes. Removing a device also needs a passkey, and ends the approvals
  that device gave. The last device cannot be removed.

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
  Scenario: the Devices page lists the devices that can approve
    When the client opens the page "/devices"
    Then the page status is 200
    And the page contains "stella-phone"
    And the page contains "Added Jan 1"

  @wip
  Scenario: a registered device lets in another, which can then approve
    Given key "stella-phone" lets in "stella-mac"
    When "stella-mac" registers with its code
    Then the client response is "registered"
    When key "stella-mac" approves "req-1"
    Then the client response is "approved"

  @wip
  Scenario: a code is given only for a passkey
    When the client asks to let in "stella-mac" without a passkey
    Then the client response is "refused"

  @wip
  Scenario: a code works once
    Given key "stella-phone" lets in "stella-mac"
    And "stella-mac" registered with its code
    When "stella-ipad" registers with the code for "stella-mac"
    Then the client response is "refused"

  @wip
  Scenario: a code stops working after five minutes
    Given key "stella-phone" lets in "stella-mac"
    And the broker clock is "2027-01-01T12:05:01Z"
    When "stella-mac" registers with its code
    Then the client response is "refused"

  @wip
  Scenario: an approval's passkey answer cannot let in a device
    When the passkey answer of "stella-phone" for "req-1" is used to let in "stella-mac"
    Then the client response is "refused"

  @wip
  Scenario: a removed device can no longer approve, and its approvals end
    Given approver key "stella-mac" is registered
    And key "stella-mac" approved "req-1"
    When key "stella-phone" removes "stella-mac"
    Then the client response is "removed"
    When the agent requests:
      | action | login   |
      | site   | logbook |
    Then the agent response is:
      | id     | req-2   |
      | status | pending |
    When key "stella-mac" approves "req-2"
    Then the client response is "refused"

  @wip
  Scenario: the last device cannot be removed
    When key "stella-phone" removes "stella-phone"
    Then the client response is "refused"
