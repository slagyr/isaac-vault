Feature: Terminal approve — the fallback at Micah's own keyboard
  When the phone is not at hand, `isaac-vault approve <id>` at Micah's
  terminal (local or over SSH) approves with the approver passphrase set
  at install. The passphrase is read from the terminal only: never from
  an argument, an environment variable or a pipe, so a model driving a
  shell cannot supply it. It is never logged or audited.

  Tracked by isaac-mr6o.

  Background:
    Given the broker clock is "2026-12-21T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref    | origin                 | username | password          |
      | amazon | https://www.amazon.com | gus      | pickled-walrus-77 |
    And the broker policy is:
      | action | site   | tier  | lease |
      | login  | amazon | lease | 15m   |
    And the approver passphrase is "teal-otter-sings"
    And the broker is running
    And the agent requested:
      | action | login  |
      | site   | amazon |

  @wip
  Scenario: the right passphrase at a terminal approves
    Given the terminal will type "teal-otter-sings"
    When "isaac-vault approve req-1" is run at a terminal
    Then the command exit code is 0
    And the status of "req-1" is:
      | status | approved |
    And the audit has entries:
      | event             | id    | key      |
      | :request/approved | req-1 | terminal |
    And the audit has 0 entries matching "teal-otter-sings"

  @wip
  Scenario: a wrong passphrase is refused
    Given the terminal will type "mallory-guess"
    When "isaac-vault approve req-1" is run at a terminal
    Then the command exit code is 1
    And the status of "req-1" is:
      | status | pending |

  @wip
  Scenario: a passphrase piped in without a terminal is refused
    Given stdin is not a terminal and holds "teal-otter-sings"
    When "isaac-vault approve req-1" is run
    Then the command exit code is 1
    And the command output contains "approve needs a terminal"
    And the status of "req-1" is:
      | status | pending |

  @wip
  Scenario: a passphrase given as an argument is refused
    When "isaac-vault approve req-1 --passphrase teal-otter-sings" is run at a terminal
    Then the command exit code is 1
    And the status of "req-1" is:
      | status | pending |
