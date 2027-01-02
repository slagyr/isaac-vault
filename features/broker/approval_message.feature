Feature: Approval message — what the vault asks Isaac to tell the approver
  Each waiting request offers a message and a link, so Isaac can tell the
  approver. The vault writes both; the crew's name is what Isaac says it
  is. Isaac asks again when a request runs out, so a repeat is quiet: at
  most one reminder an hour while nobody answers.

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
  Scenario: a waiting request offers a message and its link
    Then the approval source offers:
      | id    | message                                                                        | link                                        | quiet |
      | req-1 | scrapper wants to sign in to logbook for 30 days. Approve within 5 minutes: | https://approve.example:8443/approval/req-1 | false |

  @wip
  Scenario: asking again after nobody answered is quiet for an hour
    Given the broker clock is "2027-01-01T12:06:00Z"
    And the agent requested:
      | action | login    |
      | site   | logbook  |
      | crew   | scrapper |
      | length | 30 days  |
    Then the approval source offers:
      | id    | quiet |
      | req-2 | true  |
    When the broker clock is "2027-01-01T13:01:00Z"
    And the agent requests:
      | action | login    |
      | site   | logbook  |
      | crew   | scrapper |
      | length | 30 days  |
    Then the approval source offers:
      | id    | quiet |
      | req-3 | false |

  @wip
  Scenario: asking again after an approval was used up is not quiet
    Given key "stella-phone" approves "req-1" for "once"
    And the agent requested:
      | action | login    |
      | site   | logbook  |
      | crew   | scrapper |
      | length | 30 days  |
    Then the approval source offers:
      | id    | quiet |
      | req-2 | false |
