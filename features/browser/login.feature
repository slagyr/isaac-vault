Feature: Browser login — the agent reads the page, the vault types the secrets
  After an approval the vault opens the site in a browser of its own. The
  agent works that browser through a few commands: look, click, type
  ordinary text, fill a field from the vault, and finish. The agent sees
  the page and what it typed itself. It never sees what the vault filled.

  Finish hands the agent the logged-in session, cookies and storage for
  that one site, and closes the vault's browser. The agent then works in
  a browser of its own, where no password was ever typed.

  A site needs no description of its pages. The vault fills nothing unless
  the page, and the frame that holds the field, are on the secret's pinned
  origin at that moment, and it puts a password only into a password box.
  Decision (2026-12-30, Micah).

  Fixtures: a real headless browser against practice pages served to it
  locally, so no live site and no network are touched. A practice sign-in
  page has the fields Device name, Username and Password, and the buttons
  Show password and Sign in. Secret values are chosen so a leak is easy
  to grep.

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

  Scenario: the agent signs in one field at a time and gets a working login
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    When key "stella-phone" approves "req-1"
    Then the status of "req-1" is:
      | status | approved                               |
      | result | sign-in open for logbook (session s-1) |
    When the agent works sign-in "s-1":
      | do     | on       | with     |
      | look   |          |          |
      | fill   | Username | username |
      | fill   | Password | password |
      | click  | Sign in  |          |
      | finish |          |          |
    Then the collected session opens "https://logbook.marigold.example/entries" signed in as "cordelia"

  Scenario: a site that asks on three pages needs no special setup
    Given practice site "https://helm.marigold.example" asks for each part on its own page
    And the agent requested:
      | action | login |
      | site   | helm  |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do     | on       | with          |
      | fill   | Username | username      |
      | click  | Next     |               |
      | fill   | Password | password      |
      | click  | Next     |               |
      | fill   | Code     | one-time-code |
      | click  | Verify   |               |
      | finish |          |               |
    Then the collected session opens "https://helm.marigold.example/bridge" signed in as "cordelia"

  @wip
  Scenario: a site that never leaves its page may show a filled box once signed in
    Given practice site "https://helm.marigold.example" signs in on one page and then shows "Quantity" holding "1"
    And the agent requested:
      | action | login |
      | site   | helm  |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do     | on       | with          |
      | fill   | Username | username      |
      | click  | Next     |               |
      | fill   | Password | password      |
      | click  | Next     |               |
      | fill   | Code     | one-time-code |
      | click  | Verify   |               |
      | finish |          |               |
    Then the collected session opens "https://helm.marigold.example/bridge" signed in as "cordelia"

  @wip
  Scenario: a box that still holds the code means the sign-in is not finished
    Given practice site "https://helm.marigold.example" signs in on one page and then shows "Quantity" holding "424242"
    And the agent requested:
      | action | login |
      | site   | helm  |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do     | on       | with          |
      | fill   | Username | username      |
      | click  | Next     |               |
      | fill   | Password | password      |
      | click  | Next     |               |
      | fill   | Code     | one-time-code |
      | click  | Verify   |               |
      | finish |          |               |
    Then the agent response is:
      | error | not signed in |

  Scenario: the agent sees what it typed, and never what the vault filled
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do   | on          | with           |
      | type | Device name | galley-tablet  |
      | fill | Password    | password       |
      | look |             |                |
    Then the agent sees these fields:
      | field       | value                 |
      | Device name | galley-tablet         |
      | Password    | (filled by the vault) |
    And no agent response contains "marmalade-hunter2"

  Scenario: showing the password on the page does not show it to the agent
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do    | on            | with     |
      | fill  | Password      | password |
      | click | Show password |          |
      | look  |               |          |
    Then the agent sees these fields:
      | field    | value                 |
      | Password | (filled by the vault) |
    And no agent response contains "marmalade-hunter2"

  Scenario: the password goes only into a password box
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do   | on          | with     |
      | fill | Device name | password |
    Then the agent response is:
      | error | not a password field |

  Scenario: nothing is filled on another site
    Given practice site "https://logbook.marigold.example" redirects its sign-in page to "https://logbook.mallory.example"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do   | on       | with     |
      | fill | Password | password |
    Then the agent response is:
      | error | not the approved site |
    And practice site "https://logbook.mallory.example" received 0 sign-ins

  Scenario: nothing is filled in a form embedded from another site
    Given practice site "https://logbook.marigold.example" embeds its sign-in form from "https://logbook.mallory.example"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do   | on       | with     |
      | fill | Password | password |
    Then the agent response is:
      | error | not the approved site |
    And practice site "https://logbook.mallory.example" received 0 sign-ins

  Scenario: there is no sign-in to work before approval
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    When the agent works sign-in "s-1":
      | do   | on | with |
      | look |    |      |
    Then the agent response is:
      | error | unknown session |

  Scenario: a finished sign-in is closed to the agent
    Given the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do     | on       | with     |
      | fill   | Username | username |
      | fill   | Password | password |
      | click  | Sign in  |          |
      | finish |          |          |
      | look   |          |          |
    Then the agent response is:
      | error | unknown session |

  Scenario: a password the site rejects leaves the agent without a session
    Given these practice sites accept:
      | origin                           | username | password      | one-time-code |
      | https://logbook.marigold.example | cordelia | changed-since |               |
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do     | on       | with     |
      | fill   | Username | username |
      | fill   | Password | password |
      | click  | Sign in  |          |
      | finish |          |          |
    Then the agent response is:
      | error | not signed in |

  Scenario: the handed-over session holds only the approved site
    Given practice site "https://logbook.marigold.example" also sets a cookie for "https://ads.example"
    And the agent requested:
      | action | login   |
      | site   | logbook |
    And key "stella-phone" approved "req-1"
    When the agent works sign-in "s-1":
      | do     | on       | with     |
      | fill   | Username | username |
      | fill   | Password | password |
      | click  | Sign in  |          |
      | finish |          |          |
    Then the collected session has cookies only for "logbook.marigold.example"
