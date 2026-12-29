Feature: Browser login — a real browser signs in, and the agent gets the session
  After an approval the broker signs in with a real browser of its own.
  It fills the username, the password and, where the site asks, a
  one-time code. The agent then collects the logged-in session: cookies
  and storage for that one site, once. Passwords and one-time codes
  never leave the broker.

  The broker fills nothing unless the page, and the frame that holds
  the form, are on the secret's pinned origin at that moment.

  Fixtures: a real headless browser against practice pages served to it
  locally, so no live site and no network are touched. Secret values are
  chosen so a leak is easy to grep.

  Tracked by isaac-jjvl.

  Background:
    Given the broker clock is "2026-12-29T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref     | origin                           | username | password          | one-time-code |
      | logbook | https://logbook.marigold.example | cordelia | marmalade-hunter2 |               |
      | helm    | https://helm.marigold.example    | cordelia | pickled-walrus-77 | 424242        |
    And the broker policy is:
      | action | site    | tier  | lease |
      | login  | logbook | lease | 15m   |
      | login  | helm    | lease | 15m   |
    And these practice sites accept:
      | origin                           | username | password          | one-time-code |
      | https://logbook.marigold.example | cordelia | marmalade-hunter2 |               |
      | https://helm.marigold.example    | cordelia | pickled-walrus-77 | 424242        |
    And actions run in a real browser
    And approver key "stella-phone" is registered
    And the broker is running

  @wip
  Scenario: an approved login gives the agent a working session
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | approved                           |
      | result | logged in to logbook (session s-1) |
    When the agent collects session "s-1"
    Then the collected session opens "https://logbook.marigold.example/entries" signed in as "cordelia"

  @wip
  Scenario: a site that asks for a one-time code gets it from the vault
    Given the agent requested:
      | action | login |
      | site   | helm  |
    When key "stella-phone" approves "req-1"
    And the agent collects session "s-1"
    Then the collected session opens "https://helm.marigold.example/bridge" signed in as "cordelia"

  @wip
  Scenario: the password and the code reach the site and never the agent
    Given the agent requested:
      | action | login |
      | site   | helm  |
    When key "stella-phone" approves "req-1"
    And the agent collects session "s-1"
    Then practice site "https://helm.marigold.example" received 1 sign-in
    And no agent response contains "pickled-walrus-77"
    And no agent response contains "424242"

  @wip
  Scenario: a sign-in page that leads to another site is never filled
    Given practice site "https://logbook.marigold.example" redirects its sign-in page to "https://logbook.mallory.example"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | failed          |
      | result | origin mismatch |
    And practice site "https://logbook.mallory.example" received 0 sign-ins

  @wip
  Scenario: a form embedded from another site is never filled
    Given practice site "https://logbook.marigold.example" embeds its sign-in form from "https://logbook.mallory.example"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | failed           |
      | result | execution failed |
    And practice site "https://logbook.mallory.example" received 0 sign-ins

  @wip
  Scenario: a password the site rejects reports failure and leaves no session
    Given these practice sites accept:
      | origin                           | username | password      | one-time-code |
      | https://logbook.marigold.example | cordelia | changed-since |               |
    And the agent requested:
      | action | login   |
      | site   | logbook |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | failed           |
      | result | execution failed |
    When the agent collects session "s-1"
    Then the agent response is:
      | error | unknown session |

  @wip
  Scenario: a session is collected once, and holds only the approved site
    Given practice site "https://logbook.marigold.example" also sets a cookie for "https://ads.example"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent collects session "s-1"
    Then the collected session has cookies only for "logbook.marigold.example"
    When the agent collects session "s-1"
    Then the agent response is:
      | error | unknown session |
