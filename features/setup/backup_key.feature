Feature: Backup key — losing a phone does not mean losing the vault
  `isaac-vault add-key` at a root terminal prints a one-time code that
  registers one more passkey. Two keys at most. Either approves, and
  either can be revoked without touching the other.

  Tracked by isaac-3dwy.

  Background:
    Given a fake host with agent user "cordelia"
    And the setup config is:
      | broker-user     | _isaacvault                  |
      | witness-user    | _isaacwitness                |
      | approval-origin | https://approve.example:8443 |
      | funnel-origin   | https://approve.example      |
    And approver key "stella-phone" is registered

  @wip
  Scenario: a second key registers, and either key approves
    When "isaac-vault add-key" is run at a terminal as "root"
    And key "stella-tablet" registers with the printed code
    Then the registration response is "registered"
    And key "stella-phone" can approve a request
    And key "stella-tablet" can approve a request

  @wip
  Scenario: only root can open registration for a second key
    When "isaac-vault add-key" is run at a terminal as "cordelia"
    Then the command exit code is 1
    And the command output contains "add-key requires a root terminal"

  @wip
  Scenario: the code works once
    Given "isaac-vault add-key" was run at a terminal as "root"
    And key "stella-tablet" registered with the printed code
    When key "mallory-laptop" registers with the printed code
    Then the registration response is "refused"

  @wip
  Scenario: the code expires after five minutes
    Given "isaac-vault add-key" was run at a terminal as "root"
    And 301 seconds have passed
    When key "stella-tablet" registers with the printed code
    Then the registration response is "refused"

  @wip
  Scenario: a third key is refused until one is revoked
    Given approver key "stella-tablet" is registered
    When "isaac-vault add-key" is run at a terminal as "root"
    Then the command exit code is 1
    And the command output contains "two keys are registered; revoke one first"
    When "isaac-vault revoke-key stella-phone" is run at a terminal as root
    And "isaac-vault add-key" is run at a terminal as "root"
    Then the command exit code is 0

  @wip
  Scenario: revoking the lost phone leaves the backup working
    Given approver key "stella-tablet" is registered
    When "isaac-vault revoke-key stella-phone" is run at a terminal as root
    Then approver key "stella-phone" is not registered
    And key "stella-tablet" can approve a request
