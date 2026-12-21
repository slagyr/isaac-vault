Feature: Approval page — the human sees what the broker stored, and nothing else
  The broker serves its own approval page on the approval origin. The
  page renders the request from the broker's store, never from agent
  text, and offers the WebAuthn challenge for exactly that request. The
  page loads only its own content: no third-party scripts, no framing.
  Any other origin, including another port on the same host, gets
  nothing.

  The broker is also an approval source on Isaac's relay
  (:isaac.agent/approval-sources), so `isaac approvals` lists its
  pending requests with the same broker-written summary.

  Tracked by isaac-mr6o.

  Background:
    Given the broker clock is "2026-12-21T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref    | origin                 | username | password          |
      | amazon | https://www.amazon.com | gus      | pickled-walrus-77 |
    And the broker policy is:
      | action   | site   | tier    | lease |
      | checkout | amazon | per-use |       |
    And approver key "stella-phone" is registered
    And the broker is running
    And the agent requested:
      | action | checkout |
      | site   | amazon   |
      | max    | 50       |

  @wip
  Scenario: the page shows the broker's summary for the request
    When the client opens the approval page for "req-1" from origin "https://approve.example:8443"
    Then the page status is 200
    And the page contains "checkout on amazon, at most $50"
    And the page does not contain "pickled-walrus-77"

  @wip
  Scenario: the page loads only its own content and cannot be framed
    When the client opens the approval page for "req-1" from origin "https://approve.example:8443"
    Then the page headers include:
      | header                  | value                                      |
      | Content-Security-Policy | default-src 'self'; frame-ancestors 'none' |
      | X-Content-Type-Options  | nosniff                                    |
      | Cache-Control           | no-store                                   |

  @wip
  Scenario: the page is not served on another port of the same host
    When the client opens the approval page for "req-1" from origin "https://approve.example"
    Then the page status is 404

  @wip
  Scenario: a key approves from the page and the request runs
    When key "stella-phone" approves "req-1" from the approval page
    Then the status of "req-1" is:
      | status | approved |

  @wip
  Scenario: the broker lists its pending requests on Isaac's approval relay
    When the approval source lists pending requests
    Then the approval source returns:
      | id    | summary                         |
      | req-1 | checkout on amazon, at most $50 |
