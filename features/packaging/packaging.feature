Feature: Packaging — one root-run script installs a pinned vault nobody else can change
  `package` takes a full commit SHA, fetches that source itself, builds it
  as an unprivileged user and installs the result root-owned, in a
  directory of its own per version. The `isaac-vault` command points at
  the version in use and moves only when an install is complete.

  It never runs setup, and never touches tokens, users or launchd.

  Tests run against a fake host: downloads, builds, users and files are
  recorded, never touched.

  Tracked by isaac-hpnz.

  Background:
    Given a package host with agent user "cordelia" and build user "_vaultbuild"
    And commit "1111111111111111111111111111111111111111" is published
    And commit "2222222222222222222222222222222222222222" is published
    And the package script is owned by "root" with mode "755"
    And these programs are on the host:
      | program   | owner |
      | java      | root  |
      | node      | root  |
      | tailscale | root  |

  @wip
  Scenario: a full commit installs everything root-owned and closed to others
    When the package script is run as root with "1111111111111111111111111111111111111111"
    Then the package exit code is 0
    And version "1111111111111111111111111111111111111111" is installed with:
      | part              | owner | writable by others |
      | vault jar         | root  | no                 |
      | dependency jars   | root  | no                 |
      | 1Password sidecar | root  | no                 |
      | browser sidecar   | root  | no                 |
      | browser           | root  | no                 |
      | command           | root  | no                 |
    And the command runs version "1111111111111111111111111111111111111111"
    And the package output contains ":java"
    And the package output contains ":classpath"

  @wip
  Scenario Outline: anything but a full commit SHA is refused
    When the package script is run as root with "<version>"
    Then the package exit code is 1
    And the package output contains "a full 40-character commit SHA is required"
    And the package host is unchanged

    Examples:
      | version |
      | main    |
      | v0.1.0  |
      | 1111111 |

  @wip
  Scenario Outline: a script someone else could change refuses to run
    Given the package script is owned by "<owner>" with mode "<mode>"
    When the package script is run as root with "1111111111111111111111111111111111111111"
    Then the package exit code is 1
    And the package output contains "run package from a root-owned copy"
    And the package host is unchanged

    Examples:
      | owner    | mode |
      | cordelia | 755  |
      | root     | 775  |

  @wip
  Scenario: downloads and builds run as the build user only
    When the package script is run as root with "1111111111111111111111111111111111111111"
    Then these ran only as "_vaultbuild":
      | fetch source     |
      | resolve jars     |
      | build jar        |
      | install sidecars |
      | download browser |

  @wip
  Scenario Outline: a program someone else could change is refused
    Given these programs are on the host:
      | program   | owner    |
      | <program> | cordelia |
    When the package script is run as root with "1111111111111111111111111111111111111111"
    Then the package exit code is 1
    And the package output contains "<program> can be changed by someone other than root"
    And the package host is unchanged

    Examples:
      | program   |
      | java      |
      | node      |
      | tailscale |

  @wip
  Scenario: an installed version is never overwritten
    Given version "1111111111111111111111111111111111111111" is installed and in use
    When the package script is run as root with "1111111111111111111111111111111111111111"
    Then the package exit code is 1
    And the package output contains "already installed"
    And the package host is unchanged

  @wip
  Scenario: a failed install leaves the previous version in use
    Given version "1111111111111111111111111111111111111111" is installed and in use
    And the "build jar" step will fail
    When the package script is run as root with "2222222222222222222222222222222222222222"
    Then the package exit code is 1
    And the command runs version "1111111111111111111111111111111111111111"
    And version "2222222222222222222222222222222222222222" is not installed
