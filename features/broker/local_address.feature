Feature: Local address — a program streams through the vault without the key
  A program on this computer uses the vault's local address as if it were
  the service's own. It shows a local pass that is worth nothing anywhere
  else. While a person's approval lasts, the vault adds the site's key,
  sends the request to the approved address and passes the answer on
  piece by piece as it arrives.

  Tracked by isaac-3iaa.

  Background:
    Given the broker clock is "2027-01-01T12:00:00Z"
    And the approval origin is "https://approve.example:8443"
    And the vault holds:
      | ref   | origin                         | key               |
      | model | https://model.marigold.example | marmalade-hunter2 |
    And the broker policy is:
      | action | site  | tier     |
      | call   | model | standing |
    And these practice APIs accept:
      | origin                         | header    | key               |
      | https://model.marigold.example | x-api-key | marmalade-hunter2 |
    And site "model" allows only these calls:
      | method | path     |
      | POST   | /v1/chat |
    And programs may use the local address with pass "teaspoon"
    And approver key "stella-phone" is registered
    And the broker is running

  Scenario: an answer arrives piece by piece
    Given the agent requested:
      | action | call  |
      | site   | model |
    And key "stella-phone" approved "req-1"
    And practice API "https://model.marigold.example" answers "Once upon" and later " a time"
    When a program sends "POST" "/model/v1/chat" with pass "teaspoon"
    Then the program has received "Once upon" before the answer is finished
    And the program's finished answer is:
      | code | 200              |
      | body | Once upon a time |

  Scenario: without an approval nothing is sent, and a person is asked
    When a program sends "POST" "/model/v1/chat" with pass "teaspoon"
    Then the program's finished answer is:
      | code | 403                                      |
      | body | {"error":"approval needed","id":"req-1"} |
    And practice API "https://model.marigold.example" received 0 calls

  # isaac-yli7
  @wip
  Scenario: the person asked sees which program wants in
    When a program sends "POST" "/model/v1/chat" with pass "teaspoon"
    And the client opens the list of waiting requests
    Then the page contains "model"
    And the page contains "program asked just now"

  Scenario: a program without the local pass is turned away
    Given the agent requested:
      | action | call  |
      | site   | model |
    And key "stella-phone" approved "req-1"
    When a program sends "POST" "/model/v1/chat" with pass "guess"
    Then the program's finished answer is:
      | code | 401 |
    And practice API "https://model.marigold.example" received 0 calls

  Scenario: a call outside the site's list is refused and not sent
    Given the agent requested:
      | action | call  |
      | site   | model |
    And key "stella-phone" approved "req-1"
    When a program sends "GET" "/model/v1/account" with pass "teaspoon"
    Then the program's finished answer is:
      | code | 403                          |
      | body | {"error":"call not allowed"} |
    And practice API "https://model.marigold.example" received 0 calls

  Scenario: ending the approval cuts an answer that is still coming
    Given the agent requested:
      | action | call  |
      | site   | model |
    And key "stella-phone" approved "req-1"
    And practice API "https://model.marigold.example" answers "Once upon" and later " a time"
    When a program sends "POST" "/model/v1/chat" with pass "teaspoon"
    And the program has received "Once upon" before the answer is finished
    And the grant for "req-1" is revoked
    Then the program's answer is cut off after "Once upon"

  Scenario: the key is blanked even when it arrives in two pieces
    Given the agent requested:
      | action | call  |
      | site   | model |
    And key "stella-phone" approved "req-1"
    And practice API "https://model.marigold.example" answers "key: marmalade" and later "-hunter2."
    When a program sends "POST" "/model/v1/chat" with pass "teaspoon"
    Then the program's finished answer does not contain "marmalade-hunter2"
    And the program's finished answer does not contain "marmalade"
