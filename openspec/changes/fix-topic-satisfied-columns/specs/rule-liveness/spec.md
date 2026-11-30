# rule-liveness — delta

## ADDED Requirements

### Requirement: Naming a topic does not satisfy a repaired column

For MNA-126, GOV-115, IPL-108, IPL-118 and EQT-102, text that only opens the applicability gate
SHALL NOT satisfy the check. The check SHALL look for the substance the column names.

#### Scenario: A document only names the topic

- **WHEN** a document in the rule's family names the topic without the required substance
- **THEN** the rule emits a finding

#### Scenario: A document states the substance

- **WHEN** a document in the rule's family names the topic and states the required substance
- **THEN** the rule emits no finding

### Requirement: PLDG-011 reads each ordinary form of "lack"

PLDG-011 SHALL apply to an answer that says "lack", "lacks", "lacking" or "without" knowledge or
information.

#### Scenario: A single defendant gives an incomplete response

- **WHEN** an answer says "Defendant lacks sufficient information" without the rest of the Rule
  8(b)(5) statement
- **THEN** the rule emits a finding

#### Scenario: A single defendant gives a complete response

- **WHEN** an answer says "Defendant lacks knowledge or information sufficient to form a belief
  about the truth of the allegations"
- **THEN** the rule emits no finding

### Requirement: A fixture does not hide a known defect

A rule SHALL NOT leave the known-silent ledger because of a fixture that uses a rarer trigger
while its usual trigger is known to satisfy the check.

#### Scenario: Only a secondary trigger fires

- **WHEN** a rule fires on a secondary trigger but is satisfied by its usual trigger
- **THEN** it stays on the ledger until the check is repaired
