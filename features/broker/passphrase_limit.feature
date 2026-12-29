Feature: Passphrase limit — guessing at the terminal is seen and stopped
  Every wrong passphrase is audited, without what was typed. Five wrong
  in a row lock terminal approval for fifteen minutes. Passkeys are not
  affected, so the approver is never locked out of the phone.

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
    And the approver passphrase is "teal-otter-sings"
    And approver key "stella-phone" is registered
    And the broker is running
    And the agent requested:
      | action | login   |
      | site   | logbook |

  @wip
  Scenario: a wrong passphrase is audited without what was typed
    Given the terminal will type "mallory-guess"
    When "isaac-vault approve req-1" is run at a terminal
    Then the command exit code is 1
    And the audit has entries:
      | event            | id    | reason         |
      | :request/refused | req-1 | bad-passphrase |
    And the audit has 0 entries matching "mallory-guess"

  @wip
  Scenario: five wrong in a row lock the terminal, and a passkey still approves
    Given 5 wrong passphrases were typed for "req-1"
    And the terminal will type "teal-otter-sings"
    When "isaac-vault approve req-1" is run at a terminal
    Then the command exit code is 1
    And the command output contains "terminal approval is locked"
    And the status of "req-1" is:
      | status | pending |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | approved                           |
      | result | logged in to logbook (session s-1) |

  @wip
  Scenario: the terminal works again after fifteen minutes, restart or not
    Given 5 wrong passphrases were typed for "req-1"
    And the broker is restarted
    And the broker clock is "2026-12-29T12:15:01Z"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And the terminal will type "teal-otter-sings"
    When "isaac-vault approve req-2" is run at a terminal
    Then the command exit code is 0
    And the status of "req-2" is:
      | status | approved                           |
      | result | logged in to logbook (session s-1) |
