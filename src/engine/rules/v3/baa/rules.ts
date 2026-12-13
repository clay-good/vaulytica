/**
 * BAA ruleset — 45 rules (spec-v3.md §28 / Step 23).
 *
 * Required-clause checks per 45 CFR § 164.504(e)(2)(i)–(iii), Security
 * Rule flow-down (§ 164.314(a)), breach-notification timing (§ 164.410),
 * plus language-quality and posture rules (audit rights, indemnity
 * caps, non-narrowed security incident scope, definite return-or-
 * destruction outer bound, signed by authorized representative, etc.).
 *
 * Each rule is `applies_to_playbooks: ["baa", "baa-deep",
 * "baa-subcontractor"]` so the v2 launch suite stays unchanged when no
 * BAA playbook is active. The runner already enforces that filter at
 * `src/engine/runner.ts`.
 */

import { DEFINITION_VERB } from "../../../../extract/definition-lead.js";
import { expressDenial } from "../../_helpers.js";
import { PERIOD_COUNT } from "../../../../extract/counts.js";
import type { Rule } from "../../../finding.js";
import {
  buildBaaLanguageRule,
  buildBaaPresenceRule,
  type BaaLanguageSpec,
  type BaaPresenceSpec,
} from "./_helpers.js";

const presence = (s: BaaPresenceSpec): Rule => buildBaaPresenceRule(s);
const language = (s: BaaLanguageSpec): Rule => buildBaaLanguageRule(s);

const PHI = /(\bprotected health information\b|\bPHI\b|\bePHI\b)/i;

export const BAA_RULES: Rule[] = [
  // ────────────────────────────────────────────────────────────────
  // Required clauses — 45 C.F.R. § 164.504(e)(2)(ii)(A)–(J), (iii), (5)
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "BAA-001",
    version: "1.1.0",
    name: "Permitted uses and disclosures of PHI",
    description:
      "BAA must establish the permitted and required uses and disclosures of PHI by the business associate.",
    citation: "45 C.F.R. § 164.504(e)(2)(i)",
    missing_title: "Permitted uses-and-disclosures clause missing",
    missing_description:
      "No clause was found establishing the permitted and required uses and disclosures of PHI.",
    explanation:
      "45 CFR § 164.504(e)(2)(i) requires the BAA to set out the permitted and required uses and disclosures of Protected Health Information by the business associate. Without this clause, the agreement does not satisfy HIPAA's core contracting standard.",
    recommendation:
      "Add a section titled 'Permitted Uses and Disclosures' stating the business purposes for which the BA may use or disclose PHI.",
    present_patterns: [
      /\b(permitted|authori[sz]ed)\s+(uses|disclosures)\b/i,
      /uses\s+and\s+disclosures\s+of\s+(PHI|protected health information)/i,
    ],
  }),

  presence({
    id: "BAA-002",
    version: "1.1.0",
    name: "Use limited to permitted purposes",
    description:
      "Business associate may not use PHI for any purpose other than as permitted by the BAA or required by law.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(A)",
    missing_title: "Use-limitation clause missing",
    missing_description:
      "No clause was found prohibiting use of PHI other than as permitted or required by law.",
    explanation:
      "Under § 164.504(e)(2)(ii)(A), the contract must require the BA not to use or further disclose PHI other than as permitted by the contract or as required by law.",
    recommendation:
      "Add: 'Business Associate shall not use or disclose PHI other than as permitted or required by this Agreement or as required by law.'",
    // The statutory phrasing is "not use or FURTHER disclose", and the modal is
    // as often "will"/"may" as "shall" — the original "not use or disclose" /
    // "shall not use" pair missed the very common "Business Associate WILL not
    // use or FURTHER disclose …" combination.
    present_patterns: [
      /(?:shall|will|must|may)\s+not\s+use\s+or\s+(?:further\s+)?disclose/i,
      /(?:shall|will|must)\s+not\s+use\b/i,
    ],
  }),

  presence({
    id: "BAA-003",
    version: "1.1.0",
    name: "Appropriate safeguards clause",
    description:
      "BAA must require BA to use appropriate safeguards, including Security Rule administrative, physical, and technical safeguards.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(B)",
    missing_title: "Appropriate-safeguards clause missing",
    missing_description:
      "No safeguards clause was found covering administrative, physical, or technical protections for PHI.",
    explanation:
      "Section 164.504(e)(2)(ii)(B) requires the BA to use appropriate safeguards to prevent use or disclosure of PHI other than as provided for by the contract.",
    recommendation:
      "Add a clause obligating the Business Associate to implement appropriate administrative, physical, and technical safeguards.",
    present_patterns: [
      /(appropriate\s+safeguards|administrative.*physical.*technical|reasonable\s+safeguards)/i,
    ],
    denied_if: expressDenial(
      String.raw`appropriate\s+safeguards|administrative,?\s+physical,?\s+and\s+technical\s+safeguards`,
    ),
    denied_title: "Safeguards obligation expressly disclaimed",
    denied_description:
      "The agreement states that the business associate does not implement safeguards for PHI. \u00a7 164.504(e)(2)(ii)(B) makes the safeguards obligation mandatory.",
  }),

  presence({
    id: "BAA-004",
    version: "1.3.0",
    name: "Report improper uses or disclosures",
    description:
      "BAA must require BA to report to the covered entity any use or disclosure not provided for by the contract.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(C)",
    missing_title: "Incident-reporting clause missing",
    missing_description:
      "No clause was found requiring the BA to report uses or disclosures not provided for by the contract.",
    explanation:
      "Section 164.504(e)(2)(ii)(C) requires the BAA to obligate the BA to report any use or disclosure not authorized by the contract.",
    recommendation:
      "Add: 'Business Associate shall report to Covered Entity any use or disclosure of PHI not provided for by this Agreement.'",
    present_patterns: [
      // "report to Covered Entity" and "report to THE Covered Entity" are the
      // same obligation; the original required the article to be absent, so
      // the ordinary "report to the Covered Entity any use or disclosure …"
      // read as missing.
      // In a SUBCONTRACTOR BAA the report runs UPSTREAM to the business
      // associate, not to the covered entity — § 164.502(e)(1)(ii) makes the
      // business associate the one who must obtain the assurances, and the
      // subcontractor has no relationship with the covered entity at all. A
      // model downstream BAA was told at CRITICAL that it has no
      // incident-reporting clause, on a section headed REPORTING AND BREACH
      // NOTIFICATION.
      /(report\s+(?:to\s+)?(?:the\s+)?(?:covered\s+entity|business\s+associate)|notify\s+(?:the\s+)?(?:covered\s+entity|business\s+associate)).*?(use|disclosure|breach|incident)/i,
    ],
    denied_if: expressDenial(
      String.raw`report\s+(?:to\s+)?(?:the\s+)?covered\s+entity|notify\s+(?:the\s+)?covered\s+entity`,
    ),
    denied_title: "Incident-reporting obligation expressly disclaimed",
    denied_description:
      "The agreement states that the business associate does not report unauthorized uses or disclosures. \u00a7 164.504(e)(2)(ii)(C) requires that reporting.",
  }),

  presence({
    id: "BAA-005",
    version: "1.2.0",
    name: "Subcontractor flow-down",
    description:
      "BA must ensure subcontractors that handle PHI agree in writing to the same restrictions and conditions.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(D)",
    missing_title: "Subcontractor flow-down clause missing",
    missing_description:
      "No clause was found requiring subcontractors handling PHI to be bound by the same restrictions.",
    explanation:
      "Section 164.504(e)(2)(ii)(D) requires the BA to ensure that any subcontractor that creates, receives, maintains, or transmits PHI agrees in writing to the same restrictions and conditions that apply to the BA.",
    recommendation:
      "Add a 'Subcontractors' clause requiring written agreements imposing the same restrictions on any subcontractor handling PHI.",
    present_patterns: [
      /(sub-?contractor|sub[- ]processor).*?(same restrictions|same conditions|written contract|agree)/is,
    ],
    denied_if: expressDenial(String.raw`subcontractors?|sub.?processors?`),
    denied_title: "Subcontractor flow-down expressly disclaimed",
    denied_description:
      "The agreement states that subcontractors handling PHI are not bound by the same restrictions. \u00a7 164.504(e)(2)(ii)(D) requires the flow-down in writing.",
  }),

  presence({
    id: "BAA-006",
    version: "1.1.0",
    name: "Access to PHI (164.524)",
    description:
      "BAA must require BA to make PHI available in a Designated Record Set to satisfy 45 CFR 164.524.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(E)",
    missing_title: "Individual access clause missing",
    missing_description:
      "No clause was found requiring the BA to make PHI available for individual access under 45 CFR 164.524.",
    explanation:
      "BAAs must allow the covered entity to comply with individuals' right of access under § 164.524.",
    recommendation:
      "Add a clause: 'Business Associate shall make PHI available as necessary to comply with 45 CFR 164.524.'",
    present_patterns: [/(access\s+to\s+PHI|right\s+of\s+access|164\.524)/i],
    denied_if: expressDenial(String.raw`access\s+to\s+PHI|right\s+of\s+access`),
    denied_title: "Individual access obligation expressly disclaimed",
    denied_description:
      "The agreement states that the business associate does not provide access to PHI. \u00a7 164.524 gives the individual that right.",
  }),

  presence({
    id: "BAA-007",
    version: "1.1.0",
    name: "Amendment of PHI (164.526)",
    description:
      "BAA must require BA to make PHI available for amendment to satisfy 45 CFR 164.526.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(F)",
    missing_title: "Amendment-of-PHI clause missing",
    missing_description:
      "No clause was found requiring the BA to make PHI available for amendment under 45 CFR 164.526.",
    explanation:
      "BAAs must allow the covered entity to comply with individuals' right to amend PHI under § 164.526.",
    recommendation:
      "Add a clause: 'Business Associate shall make PHI available for amendment as required by 45 CFR 164.526.'",
    present_patterns: [/(amendment\s+of\s+PHI|amend.*?PHI|164\.526)/is],
    denied_if: expressDenial(String.raw`amendment\s+of\s+PHI|amend\s+PHI`),
    denied_title: "PHI amendment obligation expressly disclaimed",
    denied_description:
      "The agreement states that PHI is not amended on request. \u00a7 164.526 requires the business associate to make agreed amendments.",
  }),

  presence({
    id: "BAA-008",
    version: "1.1.0",
    name: "Accounting of disclosures (164.528)",
    description:
      "BAA must require BA to maintain and make available the information required to provide an accounting of disclosures.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(G)",
    missing_title: "Accounting-of-disclosures clause missing",
    missing_description:
      "No clause was found supporting individuals' right to an accounting of disclosures under 45 CFR 164.528.",
    explanation:
      "BAAs must enable covered entities to satisfy § 164.528's accounting-of-disclosures requirements.",
    recommendation:
      "Add: 'Business Associate shall maintain and make available the information required for an accounting of disclosures as required by 45 CFR 164.528.'",
    present_patterns: [/(accounting\s+of\s+disclosures|164\.528)/i],
    denied_if: expressDenial(String.raw`accounting\s+of\s+disclosures`),
    denied_title: "Accounting-of-disclosures obligation expressly disclaimed",
    denied_description:
      "The agreement states that no accounting of disclosures is maintained or provided. \u00a7 164.528 requires it.",
  }),

  presence({
    id: "BAA-009",
    version: "1.2.0",
    name: "Books and records available to HHS Secretary",
    description:
      "BAA must require BA to make its internal practices, books, and records available to HHS for compliance review.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(I)",
    missing_title: "HHS books-and-records access clause missing",
    missing_description:
      "No clause was found making BA's books and records available to the HHS Secretary.",
    explanation:
      "Section 164.504(e)(2)(ii)(I) requires BAs to make their internal practices, books, and records available to the Secretary of HHS for determining compliance.",
    recommendation:
      "Add: 'Business Associate shall make its internal practices, books, and records relating to the use and disclosure of PHI available to the Secretary of HHS for purposes of determining compliance.'",
    present_patterns: [
      /(internal\s+practices.*books.*records|books.*records.*secretary|HHS\s+secretary)/is,
    ],
    denied_if: expressDenial(String.raw`books\s+and\s+records|internal\s+practices`),
    denied_title: "HHS access to books and records expressly denied",
    denied_description:
      "The agreement states that books and records are not made available to the Secretary. \u00a7 164.504(e)(2)(ii)(I) requires that access for compliance review.",
  }),

  presence({
    id: "BAA-010",
    version: "1.3.0",
    name: "Return or destruction at termination",
    description:
      "BA must, at termination, return or destroy all PHI received from, or created on behalf of, the covered entity.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(J)",
    missing_title: "Return-or-destruction clause missing",
    missing_description:
      "No clause was found requiring return or destruction of PHI at termination of the agreement.",
    explanation:
      "Section 164.504(e)(2)(ii)(J) requires the BA, at termination and if feasible, to return or destroy all PHI received from, or created or received on behalf of, the covered entity; where that is infeasible, the protections must extend to the retained PHI. Covering copies held by subcontractors is language from HHS's sample BAA provisions, not the regulation.",
    recommendation:
      "Add: 'Upon termination, Business Associate shall return or destroy all PHI received from or created on behalf of Covered Entity, including such PHI in the possession of any subcontractor.'",
    // Broadened beyond the bare "return or destroy" / "destroy all PHI" forms:
    // the required §164.504(e) clause is just as often written with the verbs
    // reversed ("destroy or return"), as a verb+noun pair ("return or
    // destruction of"), or in the canonical infeasibility form ("return all
    // PHI, or if return is infeasible, destroy such/the PHI"). The destroy
    // branch keeps a determiner (all/the/such) so a Security-Rule safeguards
    // mention ("prevent destruction of PHI") is the only pre-existing overlap,
    // not a newly broadened one.
    present_patterns: [
      /(return\s+or\s+destroy|destroy\s+or\s+return|return\s+or\s+destruction|destruction\s+of\s+PHI|destroy\s+(?:all|the|such)\s+PHI)/i,
    ],
    // Express-denial guard. § 164.504(e)(2)(ii)(J) requires return or
    // destruction of PHI at termination; "Business Associate need not return
    // or destroy PHI" uses the same words the requirement does, so the BAA
    // that keeps PHI indefinitely read as compliant while one merely silent
    // was flagged.
    denied_if: [
      // Same carve-out guard: § 164.504(e)(2)(ii)(J) itself contemplates
      // retention where return or destruction is INFEASIBLE, and legal-hold
      // language uses the identical "not required to return" phrasing.
      /\b(?:need\s+not|shall\s+not|must\s+not|will\s+not|is\s+not\s+required\s+to|does\s+not\s+(?:have\s+to)?)\s+(?:return|destroy)\b(?![^.]{0,90}\b(?:applicable\s+law|by\s+law|required\s+by\s+law|legal\s+(?:hold|obligation|requirement)|retention\s+(?:schedule|requirement)|infeasible)\b)[^.]{0,60}?\bPHI/i,
      /\bno\s+obligation\s+to\s+(?:return|destroy)\b/i,
      /\bPHI\b[^.]{0,40}?\b(?:need\s+not|(?:shall|will|must)\s+not)\s+be\s+(?:returned|destroyed)/i,
      /\bmay\s+retain\s+(?:all\s+|any\s+)?PHI\s+(?:indefinitely|permanently)/i,
    ],
    denied_title: "Return-or-destruction of PHI expressly excused",
    denied_description:
      "The BAA states that the business associate need not return or destroy PHI at termination. \u00a7 164.504(e)(2)(ii)(J) requires return or destruction where feasible, and permits indefinite retention only with the infeasibility recital plus continuing protections \u2014 an outright excusal leaves PHI with a former vendor under no ongoing obligation.",
  }),

  presence({
    id: "BAA-011",
    version: "1.1.0",
    name: "Termination right for material breach",
    description:
      "Covered entity must have the right to terminate the BAA for material breach by the business associate.",
    citation: "45 C.F.R. § 164.504(e)(2)(iii)",
    missing_title: "Termination-for-breach clause missing",
    missing_description:
      "No clause was found giving Covered Entity the right to terminate for material breach.",
    explanation:
      "Section 164.504(e)(2)(iii) requires the contract to authorize termination if the covered entity determines the business associate has violated a material term; the cure-or-terminate steps come from § 164.504(e)(1)(ii).",
    recommendation:
      "Add a termination-for-breach clause with a defined cure period and explicit reference to material breach of HIPAA obligations.",
    present_patterns: [/(material\s+breach|terminate.*?breach|breach.*?(terminate|termination))/is],
  }),

  presence({
    id: "BAA-012",
    version: "1.1.0",
    name: "Authorization to terminate if cure infeasible",
    description: "BAA should authorize termination when cure of a material breach is not feasible.",
    citation: "45 C.F.R. § 164.504(e)(2)(iii)",
    missing_title: "No 'cure infeasible' termination right",
    missing_description:
      "Termination clause does not address the case where cure of a material breach is infeasible.",
    explanation:
      "BAAs should permit termination when a cure is not feasible, mirroring HHS's expected drafting.",
    recommendation:
      "Add language allowing termination if cure is infeasible or if BA fails to cure within a reasonable period.",
    // "Immediately if cure is not POSSIBLE" is the same right as "if cure is
    // not FEASIBLE", and a BAA that gives the covered entity a thirty-day cure
    // period writes the failure as "has not cured", not as "fails to cure" —
    // the only failure form the patterns read. A § 164.504(e)(2)(iii)-
    // compliant termination clause therefore reported the right it grants as
    // missing.
    present_patterns: [
      /(cure\s+is\s+not\s+feasible|cure\s+is\s+infeasible|infeasible\s+to\s+cure|fail.*cure)/i,
      /cure\s+is\s+(?:not\s+)?(?:possible|practicable|impossible|impracticable)/i,
      /(?:has|have|does|do)\s+not\s+cure[ds]?\b/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Security Rule flow-down — § 164.314(a)(2)
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "BAA-013",
    name: "Security Rule compliance required",
    description:
      "BAA must require BA to comply, where applicable, with the Security Rule with respect to ePHI.",
    citation: "45 C.F.R. § 164.314(a)(2)(i)",
    missing_title: "Security Rule compliance clause missing",
    missing_description:
      "No clause was found requiring BA to comply with the HIPAA Security Rule (45 CFR Part 164 Subpart C).",
    explanation:
      "Section 164.314(a)(2)(i) requires BAs that maintain ePHI to comply with the Security Rule.",
    recommendation:
      "Add: 'Business Associate shall comply with the Security Rule with respect to electronic PHI, including implementing administrative, physical, and technical safeguards.'",
    present_patterns: [/(security\s+rule|164\.30[0-9]|administrative.*?physical.*?technical)/i],
  }),

  presence({
    id: "BAA-014",
    version: "1.1.0",
    name: "Administrative safeguards referenced",
    description: "BAA should reference administrative safeguards required by the Security Rule.",
    citation: "45 C.F.R. § 164.308",
    missing_title: "Administrative safeguards not referenced",
    missing_description: "No reference to administrative safeguards was found.",
    explanation:
      "Section 164.308 requires administrative safeguards (workforce training, contingency planning, periodic risk assessment).",
    recommendation:
      "Reference 45 CFR § 164.308 (Administrative Safeguards) in the security clause.",
    // The § 164.504(e)(2)(ii)(B) coordinated list — "administrative,
    // physical, and technical safeguards" — is the single most common BAA
    // safeguards wording; the adjacent-bigram pattern alone missed it.
    present_patterns: [
      /administrative\s+safeguards|administrative\s*(?:,|\s+and\b)[^.]{0,40}?\bsafeguards|164\.308/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-015",
    version: "1.1.0",
    name: "Physical safeguards referenced",
    description: "BAA should reference physical safeguards required by the Security Rule.",
    citation: "45 C.F.R. § 164.310",
    missing_title: "Physical safeguards not referenced",
    missing_description: "No reference to physical safeguards was found.",
    explanation:
      "Section 164.310 requires physical safeguards (facility access controls, workstation security, device controls).",
    recommendation: "Reference 45 CFR § 164.310 (Physical Safeguards) in the security clause.",
    // "administrative, physical, and technical safeguards" — see BAA-014.
    present_patterns: [
      /physical\s+safeguards|physical\s*(?:,|\s+and\b)[^.]{0,40}?\bsafeguards|164\.310/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-016",
    name: "Technical safeguards referenced",
    description: "BAA should reference technical safeguards required by the Security Rule.",
    citation: "45 C.F.R. § 164.312",
    missing_title: "Technical safeguards not referenced",
    missing_description: "No reference to technical safeguards was found.",
    explanation:
      "Section 164.312 requires technical safeguards (access controls, audit logs, integrity controls, transmission security).",
    recommendation: "Reference 45 CFR § 164.312 (Technical Safeguards) in the security clause.",
    present_patterns: [/technical\s+safeguards|164\.312/i],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-017",
    version: "1.1.0",
    name: "Security incident reporting",
    description: "BAA must require BA to report security incidents to the covered entity.",
    citation: "45 C.F.R. § 164.314(a)(2)(i)(C)",
    missing_title: "Security-incident reporting clause missing",
    missing_description: "No clause was found requiring BA to report security incidents.",
    explanation:
      "Section 164.314(a)(2)(i)(C) requires BAs to report security incidents — including unsuccessful attempts — of which they become aware.",
    recommendation:
      "Add: 'Business Associate shall report to Covered Entity any security incident of which it becomes aware.'",
    present_patterns: [/\b(?:cyber)?security\s+incident/i],
  }),

  presence({
    id: "BAA-018",
    version: "1.2.0",
    name: "Subcontractor flow-down for Security Rule",
    description:
      "BA must ensure subcontractors handling ePHI agree to the Security Rule restrictions.",
    citation: "45 C.F.R. § 164.314(a)(2)(i)(B), (a)(2)(iii)",
    missing_title: "Security Rule subcontractor flow-down missing",
    missing_description:
      "No clause was found extending Security Rule obligations to subcontractors that maintain ePHI.",
    explanation:
      "Section 164.314(a)(2)(i)(B) requires the BA to ensure that any subcontractor that creates, receives, maintains, or transmits ePHI on its behalf agrees to comply with applicable Security Rule requirements; § 164.314(a)(2)(iii) applies the same contract requirements to BA–subcontractor contracts.",
    recommendation:
      "Add: 'Business Associate shall ensure that any subcontractor that creates, receives, maintains, or transmits ePHI on behalf of Business Associate agrees in writing to comply with applicable Security Rule requirements.'",
    present_patterns: [
      /(sub-?contractor|sub[- ]processor).*?(security\s+rule|safeguards|same\s+(restrictions|conditions))/is,
    ],
  }),

  // ────────────────────────────────────────────────────────────────
  // Breach notification — § 164.410
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "BAA-019",
    name: "Breach notification clause present",
    description: "BAA must require BA to notify the covered entity of a breach of unsecured PHI.",
    citation: "45 C.F.R. § 164.410",
    missing_title: "Breach notification clause missing",
    missing_description: "No clause was found requiring breach notification under 45 CFR 164.410.",
    explanation:
      "Section 164.410 requires BAs to notify covered entities of breaches of unsecured PHI.",
    recommendation:
      "Add: 'Business Associate shall notify Covered Entity of any breach of unsecured PHI without unreasonable delay and in no case later than 60 calendar days after discovery.'",
    present_patterns: [/breach\s+of\s+unsecured\s+PHI|breach\s+notification|164\.410/i],
  }),

  language({
    id: "BAA-020",
    version: "1.3.0",
    name: "Breach notification looser than 60 days",
    description:
      "Flags breach-notice timing that exceeds the 60-day outer bound or shifts the trigger to a later event.",
    citation: "45 C.F.R. § 164.410(b)",
    bad_title: "Breach notification timing exceeds 60-day HIPAA cap",
    bad_description:
      "Detected breach-notification timing greater than 60 days or tied to an event later than discovery.",
    explanation:
      "Section 164.410(b) requires notification 'without unreasonable delay and in no case later than 60 calendar days after discovery of the breach.' Longer windows or shifted triggers violate HIPAA.",
    recommendation:
      "Reduce the breach-notification window to no more than 60 calendar days from discovery; do not tie the trigger to confirmation, assessment, or harm.",
    bad_patterns: [
      // "ninety (90) days" wraps the operative digits in a parenthetical, so a
      // `\d+\s*days` match must tolerate the ")" between the number and "days"
      // — the spelled-then-numeric convention otherwise hides an over-long
      // breach window entirely.
      /\b(9[0-9]|1[0-9]{2}|[2-9][0-9]{2})\)?\s*(calendar\s+)?days\b.{0,80}(breach|notif)/is,
      /(breach|notif).{0,80}\b(9[0-9]|1[0-9]{2}|[2-9][0-9]{2})\)?\s*(calendar\s+)?days\b/is,
      // v1.2.0 — this branch accepted ANY count of business days, so "Within 5
      // business days after discovery, Business Associate shall notify…" —
      // prompt notice, far inside the limit — drew a CRITICAL "exceeds 60-day
      // HIPAA cap". It means the business-day count that runs past sixty
      // calendar days: 45 business days is nine weeks (63 days) wherever it
      // starts, while 43–44 can land either side of 60, so they assert nothing.
      // It also reads "forty-five (45) business days".
      /\b(within|not?\s+later\s+than)\s+(?:[a-z-]+\s*\(\s*)?(?<![\d.,])(4[5-9]|[5-9]\d|[1-9]\d{2})\)?\s*(business|working)\s+days?\b.{0,80}(breach|notif)/is,
    ],
    default_severity: "critical",
  }),

  presence({
    id: "BAA-021",
    name: "Breach trigger is 'discovery'",
    description:
      "Breach-notification timing should be measured from 'discovery,' not a stricter post-discovery event.",
    citation: "45 C.F.R. § 164.410(a)(2)",
    missing_title: "Breach trigger not anchored to 'discovery'",
    missing_description:
      "Could not find language tying the breach-notice clock to discovery of the breach.",
    explanation:
      "Section 164.410(a)(2) defines 'discovery' as the date the breach is known, or by exercising reasonable diligence would have been known. Shifting the trigger to a later assessment, confirmation, or harm-determination date violates HIPAA.",
    recommendation:
      "State explicitly that the notification clock begins on 'discovery' of the breach, as defined by 45 CFR § 164.410(a)(2).",
    present_patterns: [/discovery\s+of\s+(the\s+)?breach|breach.*?discover/i],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-022",
    name: "'Without unreasonable delay' language present",
    description:
      "BAA should include 'without unreasonable delay' to match HIPAA's inner timing bound.",
    citation: "45 C.F.R. § 164.410(b)",
    missing_title: "'Without unreasonable delay' language missing",
    missing_description:
      "Breach-notice clause does not include HIPAA's 'without unreasonable delay' standard.",
    explanation:
      "HIPAA's inner bound is 'without unreasonable delay' — drafters should preserve this language in addition to the 60-day outer bound.",
    recommendation:
      "Add 'without unreasonable delay and in no case later than 60 calendar days' to the breach-notification clause.",
    present_patterns: [/without\s+unreasonable\s+delay/i],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Language-quality rules
  // ────────────────────────────────────────────────────────────────
  language({
    id: "BAA-023",
    version: "1.1.0",
    name: "Security Incident narrowed to 'successful' access",
    description:
      "Flags clauses that limit 'Security Incident' to only successful unauthorized accesses — a narrowing OCR has criticized.",
    citation: "45 C.F.R. § 164.304 (Security Incident definition)",
    bad_title: "Security Incident narrowed to 'successful' access",
    bad_description:
      "Detected a definition of 'Security Incident' that excludes unsuccessful attempts.",
    explanation:
      "OCR's interpretation of 45 CFR § 164.304 is that 'Security Incident' includes unsuccessful attempts. Narrowing to 'successful' access lets material attack telemetry escape reporting.",
    recommendation:
      "Use HIPAA's full definition: 'the attempted or successful unauthorized access, use, disclosure, modification, or destruction of information or interference with system operations in an information system.'",
    bad_patterns: [
      /Security\s+Incident.{0,200}successful\s+(unauthori[sz]ed|access)/is,
      /only\s+successful\s+(unauthori[sz]ed\s+access|incidents)/i,
      // v1.0.0 caught only the "limited to SUCCESSFUL access" framing and missed
      // the more common inverse — a definition that EXCLUDES unsuccessful
      // attempts / routine pings / port scans, which narrows the § 164.304
      // definition the same way. exclude_if ("attempted or successful") still
      // clears a definition that keeps HIPAA's full wording.
      /security\s+incident[^.]{0,120}(?:(?:shall|will|must)\s+not\s+include|does\s+not\s+include|excludes?|other\s+than)[^.]{0,120}(?:unsuccessful|pings?|port\s+scans?|broadcast\s+attacks?)/is,
    ],
    // "attempted or successful" IS HIPAA's full definition — the very wording
    // this rule's own recommendation asks for. Reading the "successful" half of
    // it as a narrowing accuses the compliant definition of the narrowing it
    // forecloses.
    exclude_if: [/attempted\s+or\s+successful/i],
  }),

  language({
    id: "BAA-024",
    version: "1.3.0",
    name: "Return-or-destruction lacks definite outer bound",
    description:
      "Flags return-or-destruction language that is open-ended ('as soon as practicable', 'commercially reasonable').",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(J)",
    bad_title: "Return-or-destruction lacks definite outer bound",
    bad_description:
      "Detected return-or-destruction obligation without a definite outer time bound.",
    explanation:
      "Neither the regulation nor HHS's sample BAA provisions set a return deadline; a definite outer bound for return or destruction of PHI at termination is market practice. Open-ended timing risks indefinite PHI retention.",
    recommendation:
      "Specify a fixed number of days (e.g., 30 days) after termination for return or destruction of PHI.",
    bad_patterns: [
      /(return|destroy|destruction).{0,80}(as\s+soon\s+as\s+practicable|commercially\s+reasonable|reasonable\s+time)/i,
      // "return or destroy PHI WHEN feasible" is open-ended timing. "IF
      // feasible" is deliberately excluded — that is the statutory condition
      // at 45 C.F.R. § 164.504(e)(2)(ii)(J) ("if it is infeasible to return
      // or destroy … extend the protections"), which is correct drafting.
      /(return|destroy|destruction)[^.]{0,60}\b(?:when|as)\s+feasible\b/i,
    ],
    // "commercially reasonable EFFORTS" describes the manner of performance,
    // not the timing. A clause that also states a day count ("within 30 days of
    // termination") has the definite outer bound this rule demands.
    // A definite day count IS the outer bound this rule wants — but "thirty
    // (30) days" wraps the digits in a parenthetical, so the exclude_if must
    // tolerate the ")" or a compliant bounded clause fires as unbounded (the
    // digit-in-paren class, on the suppression side).
    //
    // v1.3.0 — `PERIOD_COUNT` reads the count in all three spellings. With
    // digits only, "in any event within thirty days" was called unbounded.
    exclude_if: [
      new RegExp(String.raw`(?:${PERIOD_COUNT})\s+(?:calendar\s+|business\s+)?days?\b`, "i"),
    ],
    default_severity: "warning",
  }),

  language({
    id: "BAA-025",
    version: "1.2.0",
    name: "Indemnity cap impairing HIPAA remedies",
    description:
      "Flags liability caps that limit damages below the covered entity's potential HIPAA penalty exposure.",
    citation: "45 C.F.R. § 160.404 (Civil Money Penalty caps)",
    bad_title: "Indemnity cap may impair HIPAA remedies",
    bad_description:
      "Detected an aggregate-liability cap that may not cover HIPAA civil money penalties at the highest tier.",
    explanation:
      "HIPAA's highest penalty tier (willful neglect not corrected) carries a calendar-year cap for identical violations, adjusted annually for inflation (45 C.F.R. § 160.404; 45 C.F.R. Part 102). A liability cap below that exposure effectively shifts HIPAA risk back to the Covered Entity.",
    recommendation:
      "Carve HIPAA-related liability out of the cap, or set the cap at a multiple of fees no lower than the HHS annual penalty cap.",
    // v1.0.0 matched "aggregate/total liability" or "liability … shall not
    // exceed"; added the "liability is capped at / limited to … fees" framing,
    // still anchored to a fee/amount-paid basis so a plain dollar cap or a
    // direct-damages limit (not a HIPAA-remedy impairment) is not flagged.
    bad_patterns: [
      /(aggregate\s+liability|total\s+liability|liability[^.]{0,40}(?:(?:shall|will|must)\s+not\s+exceed|is\s+(?:capped|limited)\s+(?:at|to)|capped\s+at|limited\s+to)).{0,120}(fees|paid|amount)/is,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-026",
    version: "1.2.0",
    name: "Covered entity audit rights preserved",
    description: "BAA should preserve the covered entity's right to audit BA's HIPAA compliance.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(I)",
    missing_title: "Covered-entity audit rights not preserved",
    missing_description:
      "No clause was found granting Covered Entity audit rights over BA's PHI handling.",
    explanation:
      "Audit rights are a market-practice complement to the books-and-records access requirement; neither the regulation nor HHS's sample BAA provisions grant the covered entity an audit right. Without audit rights, the covered entity has limited ability to verify ongoing compliance.",
    recommendation:
      "Add an audit-rights clause permitting reasonable on-site or remote audits of BA's HIPAA compliance.",
    // The right is stated as a PERMISSION, and in a downstream BAA it runs to
    // the BUSINESS ASSOCIATE rather than to the covered entity: "Business
    // Associate may, on thirty (30) days' written notice, audit
    // Subcontractor's handling of PHI or review its most recent independent
    // security assessment". None of the four nouns is in that sentence.
    present_patterns: [
      /(audit\s+rights|right\s+to\s+audit|reasonable\s+audit|conduct.*audit)/i,
      /\bmay\b[^.]{0,140}?\b(?:audit|inspect|review)\b[^.]{0,100}?\b(?:PHI|protected\s+health\s+information|security\s+assessment|records|practices)\b/i,
    ],
    default_severity: "warning",
  }),

  language({
    id: "BAA-027",
    version: "1.2.0",
    name: "Covered entity indemnifies BA for HIPAA violations",
    description:
      "Flags clauses where the covered entity indemnifies the business associate for HIPAA violations — a common vendor overreach.",
    citation: "45 C.F.R. § 164.504(e)",
    bad_title: "Covered entity indemnifies BA for HIPAA violations",
    bad_description:
      "Detected indemnification language requiring the covered entity to indemnify BA for HIPAA-related liability.",
    explanation:
      "Market practice, not an HHS position (HHS's sample BAA provisions do not address indemnification): shifting HIPAA liability from BA to the covered entity inverts the regulatory burden. The covered entity should not indemnify the BA for the BA's own HIPAA violations.",
    recommendation:
      "Restrict mutual indemnification to non-HIPAA matters, or remove the CE-to-BA indemnification entirely with respect to HIPAA breaches.",
    // v1.0.0 required "covered entity (shall|will) indemnif" with the verb
    // sitting DIRECTLY against the subject, so it caught only the barest form
    // and missed the three phrasings real indemnity clauses use: the "agrees to
    // indemnify" verb, and the standard tripartite "shall defend, indemnify and
    // hold harmless" / "shall defend and indemnify" where the "defend," /
    // "defend and" clause breaks the adjacency. Broaden the verb set, allow an
    // intervening defend/reimburse clause, accept a bare "hold harmless" grant,
    // and require the HIPAA hook so an ordinary non-HIPAA indemnity is not
    // flagged. exclude_if keeps the compliant negated / carved-out forms silent.
    bad_patterns: [
      /covered\s+entity\s+(?:shall|will|must|agrees?\s+to)\s+(?:(?:defend|reimburse)\b[^.]{0,30})?(?:indemnif|hold\s+harmless)/i,
      /(?:customer|client)\s+(?:shall|will|must|agrees?\s+to)\s+(?:(?:defend|reimburse)\b[^.]{0,30})?(?:indemnif|hold\s+harmless)[^.]{0,120}(?:HIPAA|PHI|civil\s+money\s+penalt|business\s+associate)/is,
    ],
    exclude_if: [
      /\bnot\s+(?:be\s+)?(?:obligated|required|liable)\s+to\s+(?:defend|indemnif|hold)/i,
      /\bno\s+(?:obligation|duty|liability)\s+to\s+(?:defend|indemnif|hold)/i,
      /(?:shall|will|must|does|do|agrees?)\s+not\s+(?:defend|indemnif|hold)/i,
    ],
  }),

  // ────────────────────────────────────────────────────────────────
  // Definitions and HIPAA terminology
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "BAA-028",
    version: "1.1.0",
    name: "PHI / ePHI defined or cross-referenced",
    description: "BAA should define PHI/ePHI or cross-reference the HIPAA definition.",
    citation: "45 C.F.R. § 160.103 (Definitions)",
    missing_title: "PHI / ePHI definition missing",
    missing_description: "No definition or HIPAA cross-reference for PHI or ePHI was found.",
    explanation:
      "Section 160.103 defines PHI and ePHI. Drafters should either define these terms locally or incorporate the HIPAA definition by reference.",
    recommendation:
      "Add a definitions clause that incorporates 'Protected Health Information' and 'electronic PHI' as defined at 45 CFR § 160.103.",
    present_patterns: [
      new RegExp(
        String.raw`(protected\s+health\s+information.{0,80}(?:${DEFINITION_VERB}|(?:shall|will|must)\s+have)|160\.103|PHI.*(?:shall|will|must)\s+have\s+the\s+meaning)`,
        "is",
      ),
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-029",
    name: "Minimum-necessary standard referenced",
    description: "BAA should reference HIPAA's minimum-necessary standard.",
    citation: "45 C.F.R. § 164.502(b)",
    missing_title: "Minimum-necessary standard not referenced",
    missing_description: "No reference to the minimum-necessary standard was found.",
    explanation:
      "Section 164.502(b) requires limiting use and disclosure of PHI to the minimum necessary to accomplish the intended purpose.",
    recommendation:
      "Add: 'Business Associate shall limit use and disclosure of PHI to the minimum necessary to perform its obligations under this Agreement.'",
    present_patterns: [/minimum\s+necessary|164\.502\(b\)/i],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-030",
    name: "Mitigation obligation",
    description:
      "BAA should require BA to mitigate harmful effects of any improper use or disclosure.",
    citation: "45 C.F.R. § 164.530(f) (covered-entity duty, flowed through)",
    missing_title: "Mitigation obligation missing",
    missing_description:
      "No clause was found requiring BA to mitigate harm from improper uses or disclosures.",
    explanation:
      "Section 164.530(f) requires covered entities to mitigate, to the extent practicable, any harmful effect known to them of a use or disclosure in violation of HIPAA. BAs commonly inherit this duty.",
    recommendation:
      "Add: 'Business Associate shall mitigate, to the extent practicable, any harmful effect of a use or disclosure of PHI by Business Associate in violation of this Agreement or the HIPAA Rules.'",
    present_patterns: [/(mitigate|mitigation).*?(harm|effect|disclosure|use)/is],
  }),

  presence({
    id: "BAA-031",
    version: "1.1.0",
    name: "Workforce training requirement",
    description:
      "BAA should require BA's workforce members handling PHI to be trained on its obligations.",
    citation: "45 C.F.R. § 164.530(b) / 164.308(a)(5)",
    missing_title: "Workforce training requirement missing",
    missing_description:
      "No clause was found requiring training of BA's workforce on HIPAA / BAA obligations.",
    explanation:
      "Sections 164.530(b) and 164.308(a)(5) require workforce training; BAs should flow this obligation down to their personnel.",
    recommendation: "Add a workforce-training clause referring to BA's HIPAA training program.",
    // The obligation is stated with the VERB and the workforce as its object —
    // "shall train each member of its workforce with access to PHI on its
    // HIPAA obligations" — where all three patterns wanted the noun phrase.
    present_patterns: [
      /(workforce\s+training|HIPAA\s+training|trained\s+on.{0,40}(HIPAA|PHI))/i,
      /\btrain(?:s|ing)?\b[^.]{0,100}?\b(?:workforce|personnel|employees?|staff)\b/i,
      /\b(?:workforce|personnel|employees?|staff)\b[^.]{0,80}?\btrain(?:s|ed|ing)?\b/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-032",
    version: "1.1.0",
    name: "Encryption or NIST safeguards referenced",
    description:
      "BAA should reference encryption / NIST-style safeguards for ePHI at rest and in transit.",
    citation: "45 C.F.R. § 164.312(a)(2)(iv), (e)(2)(ii)",
    missing_title: "Encryption / NIST safeguards not referenced",
    missing_description:
      "No reference to encryption (or equivalent NIST-style safeguards) was found.",
    explanation:
      "Encryption is an addressable specification under § 164.312, but is the 'safe harbor' for breach notification under HITECH. Strong BAAs reference encryption or NIST 800-53/800-66 explicitly.",
    recommendation:
      "Add an encryption clause referencing NIST 800-111 (data at rest) and NIST 800-52 (data in transit) or equivalent.",
    present_patterns: [/\b(encrypt(ion)?|NIST\s*800|FIPS\s*140)/i],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-033",
    name: "Risk assessment requirement",
    description: "BAA should require BA to conduct periodic risk assessments per § 164.308(a)(1).",
    citation: "45 C.F.R. § 164.308(a)(1)(ii)(A)",
    missing_title: "Risk-assessment requirement missing",
    missing_description: "No clause was found requiring periodic security risk assessment.",
    explanation:
      "Section 164.308(a)(1)(ii)(A) requires a risk analysis as part of the Security Management Process.",
    recommendation:
      "Add: 'Business Associate shall conduct and document periodic risk assessments per 45 CFR § 164.308(a)(1).'",
    present_patterns: [/risk\s+(assessment|analysis)/i],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-034",
    version: "1.1.0",
    name: "Sanctions policy / personnel discipline",
    description:
      "BAA should reference BA's sanctions policy for workforce members who violate HIPAA/BAA.",
    citation: "45 C.F.R. § 164.308(a)(1)(ii)(C)",
    missing_title: "Sanctions / personnel discipline policy not referenced",
    missing_description:
      "No clause was found referencing BA's sanctions policy for workforce HIPAA violations.",
    explanation: "Section 164.308(a)(1)(ii)(C) requires workforce sanctions for HIPAA violations.",
    recommendation:
      "Add a sanctions / discipline clause noting that BA maintains a written sanctions policy.",
    // "shall apply its written SANCTIONS POLICY to any member of its workforce
    // who violates the HIPAA Rules" puts the noun before the modifier, which
    // the adjacent bigram could not read.
    present_patterns: [
      /(sanction|discipline)\s+(policy|workforce|employees)/i,
      /\bsanctions?\s+polic(?:y|ies)/i,
      /\b(?:sanction|discipline|disciplinary)\w*\b[^.]{0,100}?\b(?:workforce|personnel|employees?|staff)\b/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-035",
    version: "1.2.0",
    name: "Subprocessor / vendor disclosure",
    description:
      "BAA should require BA to disclose subprocessors / downstream vendors that handle PHI.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(D)",
    missing_title: "Subprocessor disclosure clause missing",
    missing_description: "No clause was found requiring BA to disclose subprocessors handling PHI.",
    explanation:
      "Although § 164.504(e)(2)(ii)(D) speaks to flow-down, modern BAAs additionally require disclosure of the subprocessor identity for vetting.",
    recommendation:
      "Add: 'Business Associate shall maintain and make available to Covered Entity a current list of subcontractors that create, receive, maintain, or transmit PHI.'",
    present_patterns: [
      // The disclosure is as often a NOTICE OF EACH ENGAGEMENT as a standing
      // list — "shall give Business Associate notice of each such engagement"
      // is how a downstream BAA states it, and there is no list to find.
      /(list\s+of\s+sub-?processors|list\s+of\s+sub-?contractors|sub-?processor.{0,60}(disclos|maintain.*list))/is,
      /\bsub[- ]?(?:processor|contractor)[^.]{0,120}?\b(?:notice|notify|inform|disclos)/i,
      /\b(?:notice|notify|inform|disclos)\w*[^.]{0,120}?\bsub[- ]?(?:processor|contractor)/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Posture and execution
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "BAA-036",
    version: "1.2.0",
    name: "Signed by authorized representative",
    description:
      "BAA should be signed by an authorized representative of each party (satisfactory assurances).",
    citation: "45 C.F.R. §§ 164.502(e)(2), 164.504(e)",
    missing_title: "Signature block missing",
    missing_description: "No signature block was detected in the document.",
    explanation:
      "Satisfactory assurances must be documented in a written contract (45 C.F.R. §§ 164.502(e)(2), 164.504(e)); HIPAA does not require a signature, though one is good evidence of execution. Section 164.504(e)(5) extends the requirements to BA–subcontractor contracts.",
    recommendation:
      "Add signature blocks for both parties with name, title, and date of authorized representatives.",
    present_patterns: [
      /\b(?:By\s*[:|]\s*[_\-\s]+|signature\s+block|authori[sz]ed\s+(signatory|representative)|sign(ed)?\s+by)/i,
    ],
  }),

  presence({
    id: "BAA-037",
    version: "1.1.0",
    name: "Effective date present",
    description: "BAA should state an effective date.",
    citation: "45 C.F.R. § 164.504(e)",
    missing_title: "Effective date missing",
    missing_description: "No effective date was detected in the document.",
    explanation:
      "An effective date anchors the timing rules in the BAA (term, breach windows, termination).",
    recommendation: "Add an 'Effective Date' clause near the preamble.",
    // The date is as often stated without the literal phrase "Effective Date":
    // the preamble's "entered into as of December 1, 2026" and a body clause's
    // "effective as of / on the date above" both anchor the timing rules, so
    // requiring the exact phrase warned "no effective date" on a dated BAA.
    present_patterns: [
      /effective\s+date/i,
      /effective\s+(?:as\s+of|on)\b/i,
      /(?:entered\s+into|dated|made|executed)\s+as\s+of\s+\w/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-038",
    version: "1.3.0",
    name: "Term / duration clause present",
    description: "BAA should specify its term.",
    citation: "45 C.F.R. § 164.504(e)",
    missing_title: "Term / duration clause missing",
    missing_description: "No term / duration clause was detected.",
    explanation:
      "BAAs should state how long the agreement is in effect, including renewal handling.",
    recommendation: "Add a 'Term' clause specifying initial term and renewal.",
    // A BAA's canonical term is not a year count — it runs until PHI
    // disposition: "effective as of the Effective Date and terminates when
    // all PHI is destroyed or returned" (§ 164.504(e) shape).
    present_patterns: [
      /(\bterm\b.{0,40}(year|month|day)|term\s+of\s+(this\s+)?agreement|initial\s+term)/i,
      /terminates?\s+when\s+all\s+(?:the\s+)?(?:PHI|protected\s+health\s+information)/i,
      // The same § 164.504(e) shape stated from the other end — the term
      // CONTINUES UNTIL PHI disposition rather than TERMINATES WHEN it
      // happens. "…continues until the Underlying Agreement terminates and
      // all PHI is returned or destroyed" is how a supplementing BAA states
      // its term, and it matched neither of the patterns above.
      /(?:continues?|remains?\s+in\s+effect|is\s+in\s+effect|is\s+effective)\b[^.\n]{0,40}?\buntil\b[^.\n]{0,120}?\b(?:PHI|protected\s+health\s+information)\b/i,
      // A DOWNSTREAM BAA ties its term to the UPSTREAM one rather than to PHI
      // disposition — "takes effect on the date above and continues until the
      // Upstream BAA terminates" — which is the right way to state it, since
      // the subcontractor's obligations exist only for as long as the business
      // associate's do.
      /(?:takes\s+effect|is\s+effective|commences?|begins?)\b[^.\n]{0,80}?\b(?:continues?|remains?\s+in\s+effect|ends?|terminates?)\b/i,
      /(?:continues?|remains?\s+in\s+effect)\b[^.\n]{0,60}?\buntil\b[^.\n]{0,80}?\b(?:upstream|underlying|prime|master)\b/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-039",
    name: "Governing law specified",
    description: "BAA should specify the governing law.",
    citation: "45 C.F.R. § 164.504(e)",
    missing_title: "Governing-law clause missing",
    missing_description: "No governing-law clause was detected.",
    explanation:
      "Although HIPAA is federal, BAAs typically include a governing-law clause to anchor non-HIPAA contract disputes.",
    recommendation:
      "Add a governing-law clause naming the applicable state law for non-HIPAA contract matters.",
    present_patterns: [
      /(governing\s+law|governed\s+by\s+the\s+laws|laws\s+of\s+the\s+State\s+of)/i,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-040",
    version: "1.1.0",
    name: "Notice clause present",
    description: "BAA should specify how formal notices (including breach notices) are delivered.",
    citation: "45 C.F.R. § 164.410(c) (content of notification)",
    missing_title: "Notice clause missing",
    missing_description: "No notice clause was detected.",
    explanation:
      "A notice clause anchors how breach notifications and other formal communications travel between the parties.",
    recommendation:
      "Add a notice clause naming the methods (email, certified mail), addresses, and timing requirements.",
    present_patterns: [
      /(notice\s+((?:shall|will)|must)\s+be|notices\s+(under|hereunder|(?:shall|will))|notice\s+address)/i,
      // "A notice under this Agreement is given in writing to the address on
      // the signature page, and is effective on receipt" — the present tense
      // every modern drafter uses, where the patterns above want a modal.
      /\bnotices?\b[^.]{0,60}?\b(?:is|are)\s+given\b[^.]{0,80}?\b(?:in\s+writing|address)/i,
      /\bnotices?\b[^.]{0,80}?\b(?:effective\s+on\s+receipt|deemed\s+(?:given|received))/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // PHI-specific scope and posture
  // ────────────────────────────────────────────────────────────────
  presence({
    id: "BAA-041",
    name: "PHI referenced in document",
    description:
      "BAA should explicitly reference PHI or ePHI; absence likely means the wrong template.",
    citation: "45 C.F.R. § 160.103",
    missing_title: "Document does not reference PHI / ePHI",
    missing_description: "No references to Protected Health Information were detected.",
    explanation:
      "A BAA template that never mentions PHI is highly likely to be the wrong template or one missing core obligations.",
    recommendation: "Use a BAA template that explicitly references PHI and ePHI throughout.",
    present_patterns: [PHI],
  }),

  language({
    id: "BAA-042",
    version: "1.1.0",
    name: "Choice-of-law overrides federal HIPAA",
    description:
      "Flags clauses that purport to make state law control over HIPAA — preempted but indicates poor drafting.",
    citation: "45 C.F.R. § 160.203 (preemption)",
    bad_title: "Choice-of-law attempts to override HIPAA",
    bad_description: "Detected language that may purport to subordinate HIPAA to state law.",
    explanation:
      "HIPAA preempts contrary state law unless an exception applies (45 CFR § 160.203). A clause stating that state law controls 'notwithstanding HIPAA' is unenforceable and signals careless drafting.",
    recommendation:
      "Revise the governing-law clause to make clear that HIPAA controls in the event of conflict.",
    bad_patterns: [
      /(notwithstanding\s+(any\s+)?(provision\s+of\s+)?HIPAA|state\s+law\s+((?:shall|will|must)\s+)?controls?|state\s+law\s+governs)/is,
      // "the laws of Texas, which shall CONTROL OVER any conflicting FEDERAL
      // requirement" — a governing-law clause purporting to override HIPAA.
      /\b(?:(?:shall|will|must)\s+)?(?:control|prevail|govern|take\s+precedence)\s+over\s+[^.]{0,60}\bfederal\b/is,
      /\bexclusively\s+by\s+the\s+laws\s+of[^.]{0,60}\bover\s+(?:any\s+)?(?:conflicting\s+)?federal\b/is,
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-043",
    version: "1.4.0",
    name: "Survival of HIPAA obligations after termination",
    description: "BAA should state that HIPAA-related obligations survive termination.",
    citation: "45 C.F.R. § 164.504(e)(2)(ii)(J)",
    missing_title: "Survival clause for HIPAA obligations missing",
    missing_description:
      "No survival clause was found extending HIPAA obligations past termination.",
    explanation:
      "Section 164.504(e)(2)(ii)(J) requires the protections of the contract to extend to any PHI retained after termination because return or destruction is infeasible.",
    recommendation:
      "Add: 'The obligations of Business Associate under Section [X] (Return or Destruction of PHI), and the obligations applicable to any PHI that BA retains, shall survive termination.'",
    // § 164.504(e)(2)(ii)(J)'s own survival mechanism: when return or
    // destruction is infeasible, "extend the protections of this BAA" to the
    // retained PHI. A BAA quoting the regulation's mechanism has a survival
    // clause, whether or not it uses the word.
    present_patterns: [
      /survive\s+(the\s+)?termination|survival/i,
      /extend\s+the\s+protections\s+of\s+this\s+(?:BAA|Agreement)/i,
      // Same mechanism, stated as the protections CONTINUING / remaining
      // rather than being "extended": "the protections of this Agreement
      // continue for as long as the Business Associate retains the PHI".
      /protections\s+of\s+this\s+(?:BAA|Agreement)\s+(?:continue|survive|remain)/i,
    ],
    // Express-denial guard: "do not survive termination" names survival, the
    // very concept the rule looks for, so a BAA whose HIPAA obligations lapse
    // at termination scored clean.
    denied_if: [
      /\b(?:do|does|shall|will|must)\s+not\s+surviv\w+/i,
      /\bno\s+(?:obligations?|provisions?)\s+(?:(?:shall|will|must)\s+)?surviv\w+/i,
      /\bterminate\s+(?:in\s+full|entirely|completely)\s+upon\s+termination/i,
    ],
    denied_title: "Survival of HIPAA obligations expressly denied",
    denied_description:
      "The BAA states that the business associate's obligations do NOT survive termination. Confidentiality, the return-or-destruction duty, and breach reporting all have to outlive the agreement; a clause ending them at termination is worse than one that leaves survival unstated.",
    default_severity: "warning",
  }),

  presence({
    id: "BAA-044",
    version: "1.1.0",
    name: "Definitions track current HIPAA terminology",
    description:
      "BAA should track current HIPAA / HITECH terminology (Breach, Unsecured PHI, Covered Entity, Business Associate).",
    citation: "45 C.F.R. § 160.103; § 164.402",
    missing_title: "HIPAA-current terminology not present",
    missing_description: "Could not detect the post-HITECH defined terms (Breach, Unsecured PHI).",
    explanation:
      "Post-HITECH BAAs should track the modern definitions of 'Breach' (§ 164.402) and 'Unsecured PHI' (§ 164.402).",
    recommendation:
      "Add definitions for 'Breach' and 'Unsecured PHI' that cross-reference 45 CFR § 164.402.",
    present_patterns: [
      new RegExp(
        String.raw`(unsecured\s+PHI|unsecured\s+protected\s+health\s+information|164\.402|breach\s+(?:${DEFINITION_VERB}|(?:shall|will|must)\s+have))`,
        "i",
      ),
    ],
    default_severity: "warning",
  }),

  presence({
    id: "BAA-045",
    name: "Covered entity / business associate roles named",
    description:
      "BAA should clearly identify which party is the Covered Entity and which is the Business Associate.",
    citation: "45 C.F.R. § 160.103",
    missing_title: "Covered entity / business associate roles unclear",
    missing_description:
      "Could not detect both 'Covered Entity' and 'Business Associate' role labels.",
    explanation: "Both party roles must be named so the regulatory framework attaches correctly.",
    recommendation:
      "Use 'Covered Entity' and 'Business Associate' (capitalized defined terms) consistently in the preamble and throughout.",
    present_patterns: [
      /covered\s+entity.*?business\s+associate|business\s+associate.*?covered\s+entity/is,
    ],
  }),
];

if (BAA_RULES.length !== 45) {
  throw new Error(`BAA ruleset must export exactly 45 rules; got ${BAA_RULES.length}`);
}
