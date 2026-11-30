# rule-liveness — delta

## ADDED Requirements

### Requirement: The remaining topic-satisfied columns ask for their substance

BNK-113, COMM-204, EMP-151, EST-423 and RE-141 SHALL NOT be satisfied by text that only names
their topic.

#### Scenario: A document only names the topic

- **WHEN** a document in the rule's family opens the gate without the required substance
- **THEN** the rule emits a finding

#### Scenario: An order declines survivor treatment

- **WHEN** a QDRO says the alternate payee shall not be treated as the surviving spouse
- **THEN** EST-423 emits no finding, because the order addresses the point

#### Scenario: A home does not predate 1978

- **WHEN** a purchase agreement says the home was not built before 1978
- **THEN** RE-141 emits no finding

#### Scenario: Terms only prohibit an upload

- **WHEN** website terms mention uploading only to prohibit it
- **THEN** COMM-204 emits no finding

### Requirement: CHOICE-002 reports a governing law that names no place

CHOICE-002 SHALL decide by what the recorded value says, not by its length.

#### Scenario: The value is a placeholder

- **WHEN** the recorded governing law is "TBD", "State of X" or "applicable jurisdiction"
- **THEN** CHOICE-002 emits a finding

#### Scenario: The value is short but names a place

- **WHEN** the recorded governing law is "NY" or "UK"
- **THEN** CHOICE-002 emits no finding
