Feature: Setup — one sudo run that puts the token out of the agent's reach
  `isaac-vault setup` is run once by Micah with sudo. It creates the
  broker OS user, installs the launchd daemon running as that user,
  moves the 1Password service-account token into a broker-owned mode-600
  file, wires the audit witness, registers the first passkey, and then
  proves the token is gone from everywhere the agent user can read.

  Tests run against a fake host: users, files, launchd and the terminal
  are recorded, never touched. The token is "ops_FAKE-otter-token" so a
  leak is easy to grep.

  Tracked by isaac-nuww.

  Background:
    Given a fake host with agent user "zane"
    And the setup config is:
      | broker-user     | _isaacvault                  |
      | witness-user    | _isaacwitness                |
      | approval-origin | https://approve.example:8443 |
      | funnel-origin   | https://approve.example      |

  @wip
  Scenario: setup without root stops before changing anything
    When setup is run as "zane"
    Then the setup exit code is 1
    And the setup output contains "setup must run with sudo"
    And the fake host is unchanged

  @wip
  Scenario: setup creates the broker user and a daemon that runs as it
    Given the terminal will type the token "ops_FAKE-otter-token"
    When setup is run as root
    Then the setup exit code is 0
    And the fake host has user "_isaacvault" with no login shell
    And the fake host has launchd daemon "isaac-vault" with:
      | UserName  | _isaacvault |
      | RunAtLoad | true        |
    And the launchd daemon has no environment variable containing "ops_FAKE-otter-token"

  @wip
  Scenario: the token lands in a broker-owned mode-600 file and nowhere else
    Given the terminal will type the token "ops_FAKE-otter-token"
    When setup is run as root
    Then the fake host file "token" in the broker home is:
      | owner | _isaacvault |
      | mode  | 600         |
    And the setup output does not contain "ops_FAKE-otter-token"
    And no file readable by "zane" contains "ops_FAKE-otter-token"

  @wip
  Scenario: a token piped in without a terminal is refused
    Given stdin is not a terminal and holds "ops_FAKE-otter-token"
    When setup is run as root
    Then the setup exit code is 1
    And the setup output contains "token must be typed at a terminal"

  @wip
  Scenario: setup fails loudly while the agent can still reach the token
    Given the terminal will type the token "ops_FAKE-otter-token"
    And the fake host has these copies of the token:
      | place                                | owner |
      | env OP_SERVICE_ACCOUNT_TOKEN of zane | zane  |
      | ~zane/.config/isaac/op-token         | zane  |
      | ~zane/.isaac/config/machines/q.edn   | zane  |
    When setup is run as root
    Then the setup exit code is 1
    And the setup output contains:
      | token still reachable by zane: env OP_SERVICE_ACCOUNT_TOKEN       |
      | token still reachable by zane: ~zane/.config/isaac/op-token       |
      | token still reachable by zane: ~zane/.isaac/config/machines/q.edn |

  @wip
  Scenario: setup refuses an approval origin that is the Funnel origin
    Given the setup config has:
      | approval-origin | https://approve.example |
    When setup is run as root
    Then the setup exit code is 1
    And the setup output contains "approval origin must be its own tailnet-only port"

  @wip
  Scenario: audit checkpoints go to a collector the broker cannot rewrite
    Given the terminal will type the token "ops_FAKE-otter-token"
    When setup is run as root
    Then the fake host has user "_isaacwitness" with no login shell
    And the broker's checkpoint output is collected into an append-only file owned by "_isaacwitness"

  @wip
  Scenario: a missing checkpoint raises an alert
    Given the witness has collected checkpoints 1 through 4
    And the broker audit is at sequence 6
    When the witness is checked
    Then the witness reports:
      | ok      | false |
      | missing | 5     |
    And the witness log has entries matching:
      | level | event                |
      | :warn | :witness/missing-seq |

  @wip
  Scenario: the first passkey registers with a one-time code shown only at the terminal
    Given the terminal will type the token "ops_FAKE-otter-token"
    And setup has run as root and printed a registration code
    When key "stella-phone" registers with the printed code
    Then the registration response is "registered"
    And approver key "stella-phone" is registered

  @wip
  Scenario: registration is closed after the first key
    Given the terminal will type the token "ops_FAKE-otter-token"
    And setup has run as root and printed a registration code
    And key "stella-phone" registered with the printed code
    When key "mallory-laptop" registers with the printed code
    Then the registration response is "refused"

  @wip
  Scenario: a key can be revoked from the terminal
    Given approver key "stella-phone" is registered
    When "isaac-vault revoke-key stella-phone" is run at a terminal as root
    Then the command exit code is 0
    And approver key "stella-phone" is not registered
