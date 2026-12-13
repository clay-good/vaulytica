/**
 * Addenda ruleset — 20 rules (spec-v3.md §34 / Step 29).
 *
 * Spans six playbook surfaces, each scoping its slice of the
 * catalog via `applies_to_playbooks`:
 *
 *   vendor-security-addendum (ADDENDA-001..009)
 *   ai-addendum              (ADDENDA-010..016)
 *   eula                     (ADDENDA-017..018)
 *   saas-tos                 (ADDENDA-019)
 *   privacy-policy-lint      (ADDENDA-020)
 *
 * Where there is no controlling regulator (the AI-addendum group)
 * citations are explicit "consensus practice, not statute"
 * (NIST AI RMF / EU AI Act / FTC enforcement actions).
 */

import { DEFINITION_VERB } from "../../../../extract/definition-lead.js";
import { expressDenial } from "../../_helpers.js";
import type { Rule } from "../../../finding.js";
import {
  buildLanguageRule,
  buildPresenceRule,
  type LanguageSpec,
  type PresenceSpec,
  type RegulatedRuleConfig,
} from "../_regulated-rule.js";
import { PERIOD_COUNT } from "../../../../extract/counts.js";

const SECURITY_PLAYBOOKS = ["vendor-security-addendum"];
const AI_PLAYBOOKS = ["ai-addendum"];
const EULA_PLAYBOOKS = ["eula"];
const TOS_PLAYBOOKS = ["saas-tos"];
// The baseline privacy-disclosure check belongs to every privacy NOTICE, not
// only to the generic linter.
//
// `privacy-notice-us` and `privacy-notice-gdpr` carry the regime-specific PNOT
// content checks, and those are assertion-gated — dormant unless the reviewer
// asserts `--regime`, because which law applies is the attorney's call. That
// left the SPECIFIC families with less review than the generic one by default:
// a deliberately deficient US consumer privacy notice, routed to
// `privacy-notice-us`, reported nothing at all, while the same document read
// as `privacy-policy-lint` reported the missing disclosures. ADDENDA-020 opines
// on none of the regime questions — it asks only whether the enumerated
// disclosures are there — so it is the right floor under all three.
const PRIVACY_PLAYBOOKS = ["privacy-policy-lint", "privacy-notice-us", "privacy-notice-gdpr"];

const URL_BY_CITATION: Record<string, string> = {
  "NIST SP 800-53": "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
  "NIST AI RMF": "https://www.nist.gov/itl/ai-risk-management-framework",
  "FIPS 140-3": "https://csrc.nist.gov/publications/detail/fips/140/3/final",
  "EU AI Act": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
  "FTC enforcement actions on AI claims":
    "https://www.ftc.gov/business-guidance/blog/2023/02/keep-your-ai-claims-check",
  "CCPA § 1798.130":
    "https://leginfo.legislature.ca.gov/faces/codes_displaySection.xhtml?lawCode=CIV&sectionNum=1798.130",
  "GDPR Article 13": "https://eur-lex.europa.eu/eli/reg/2016/679/oj#d1e2208-1-1",
  "GDPR Article 14": "https://eur-lex.europa.eu/eli/reg/2016/679/oj#d1e2255-1-1",
  "COPPA 16 C.F.R. § 312.4":
    "https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-312/section-312.4",
  "EU Digital Content Directive 2019/770": "https://eur-lex.europa.eu/eli/dir/2019/770/oj",
  "EU Consumer Rights Directive 2011/83": "https://eur-lex.europa.eu/eli/dir/2011/83/oj",
  "ROSCA 15 U.S.C. § 8403": "https://www.law.cornell.edu/uscode/text/15/8403",
  // The generic GDPR fallback, below the two anchored deep-links above. Two
  // citations in this file reached NEITHER of those — "GDPR **Art.** 17" (the
  // other abbreviation) and "GDPR Article **28(2)**" (a different article) —
  // and fell through to the default, which asserted NIST as the authority for
  // the right to erasure.
  GDPR: "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
};

/**
 * The URL for a citation, most specific key first.
 *
 * 🚨 Two things were wrong here. Matching was in OBJECT KEY ORDER, so adding a
 * generic key would have shadowed the anchored `GDPR Article 13` / `14`
 * deep-links depending on where it landed in the literal; longest-key-first
 * makes specificity explicit instead of implicit.
 *
 * And the fall-through returned **`https://www.nist.gov/`** — a real authority
 * for an unrelated standards body, asserted for any citation the table did not
 * recognize. Every citation that actually reached it was a GDPR one, so the
 * default was 100% wrong and 0% right, and it failed QUIETLY: the finding
 * still looked cited. **Asserting no authority is honest; asserting the wrong
 * one is not.** An empty `source_url` is an accepted state — a custom
 * playbook's team-policy citation carries one — and the citation gates read it
 * as "no public source", which is exactly what an unrecognized citation has.
 */
function urlForCitation(citation: string): string {
  const keys = Object.keys(URL_BY_CITATION).sort((a, b) => b.length - a.length);
  for (const key of keys) {
    if (citation.startsWith(key)) return URL_BY_CITATION[key] ?? "";
  }
  return "";
}

function makeConfig(applies_to_playbooks: string[]): RegulatedRuleConfig {
  return {
    category: "addenda",
    applies_to_playbooks,
    cite_for(citation: string) {
      return {
        id: `addenda-${citation.replace(/[^A-Za-z0-9]+/g, "-").toLowerCase()}`,
        source_url: urlForCitation(citation),
      };
    },
  };
}

const CONFIG_SECURITY = makeConfig(SECURITY_PLAYBOOKS);
const CONFIG_AI = makeConfig(AI_PLAYBOOKS);
const CONFIG_EULA = makeConfig(EULA_PLAYBOOKS);
const CONFIG_TOS = makeConfig(TOS_PLAYBOOKS);
const CONFIG_PRIVACY = makeConfig(PRIVACY_PLAYBOOKS);

const presenceSec = (s: PresenceSpec): Rule => buildPresenceRule(s, CONFIG_SECURITY);
const presenceAi = (s: PresenceSpec): Rule => buildPresenceRule(s, CONFIG_AI);
const presenceEula = (s: PresenceSpec): Rule => buildPresenceRule(s, CONFIG_EULA);
const presenceTos = (s: PresenceSpec): Rule => buildPresenceRule(s, CONFIG_TOS);
const presencePrivacy = (s: PresenceSpec): Rule => buildPresenceRule(s, CONFIG_PRIVACY);
const languageAi = (s: LanguageSpec): Rule => buildLanguageRule(s, CONFIG_AI);

export const ADDENDA_RULES: Rule[] = [
  // ────────────────────────────────────────────────────────────────
  // Vendor Security Addendum (ADDENDA-001..009)
  // ────────────────────────────────────────────────────────────────
  presenceSec({
    id: "ADDENDA-001",
    name: "Specific security measures listed",
    description:
      "Vendor Security Addendum must enumerate specific security measures rather than a generic 'industry-standard' hand-wave.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Specific security measures missing",
    missing_description:
      "No enumeration of specific security controls (access control, encryption, vulnerability management, etc.) was found.",
    explanation:
      "A pure 'industry-standard' commitment is unenforceable. Customers need an enumerated list to verify and audit against.",
    recommendation:
      "Enumerate specific controls (e.g., access control / MFA, encryption-at-rest, encryption-in-transit, vulnerability management, logging, incident response).",
    present_patterns: [
      /(access\s+control|multi[- ]factor|MFA)/i,
      // The encryption control is at least as often stated with the VERB
      // ("Customer Data is encrypted at rest / in transit") as the noun
      // "encryption at rest", which the noun-only pattern missed.
      /(encrypt\w*\s+(?:at\s+rest|in\s+transit)|TLS\s+1\.[23])/i,
      /(vulnerability\s+management|patching|configuration\s+management|logging\s+and\s+monitoring)/i,
    ],
    default_severity: "warning",
  }),
  presenceSec({
    id: "ADDENDA-002",
    name: "Security-review cadence stated",
    description:
      "Vendor Security Addendum must state the cadence for security reviews / audits / certifications.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Security-review cadence missing",
    missing_description:
      "No cadence (annual / quarterly / etc.) for security reviews / SOC 2 audits / ISO 27001 reviews was found.",
    explanation: "Without cadence the addendum carries no operational commitment.",
    recommendation:
      "State the cadence: e.g., 'Vendor shall maintain a current SOC 2 Type II report renewed annually.'",
    present_patterns: [
      new RegExp(
        String.raw`(annual\w*|annually|quarterly|every\s+${PERIOD_COUNT}\s+(?:months?|years?))\b[^.]{0,80}(?:audit|review|assessment|certification|attestation|SOC\s*2|ISO\s*27001)`,
        "i",
      ),
      // The cadence as often TRAILS the review verb — "review access privileges
      // at least quarterly", "audit … no more than once per year", "penetration
      // testing … at least annually" — and "once per year" is not in the list
      // above.
      new RegExp(
        String.raw`(?:audit|review|assessment|penetration\s+test|pen\s+test|scan)\w*[^.]{0,80}(?:annual\w*|annually|quarterly|monthly|semi-?annually|once\s+(?:per|a|each)\s+(?:year|quarter|month)|every\s+${PERIOD_COUNT}\s+(?:months?|years?))`,
        "i",
      ),
    ],
    default_severity: "warning",
  }),
  presenceSec({
    id: "ADDENDA-003",
    name: "Right-to-audit or SOC 2 substitution",
    description:
      "Vendor Security Addendum must provide a right-to-audit (customer-initiated) or a SOC 2 / ISO 27001 substitution clause.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Right-to-audit / SOC 2 substitution missing",
    missing_description:
      "Neither a customer right-to-audit nor a SOC 2 / ISO 27001 substitution was found.",
    explanation:
      "Customers must be able to verify the vendor's security posture either directly (audit) or via an independent attestation.",
    recommendation:
      "Add: 'Customer may audit Vendor's security controls annually with reasonable notice, or in lieu of an audit Vendor will deliver a current SOC 2 Type II report.'",
    present_patterns: [
      /(right\s+to\s+audit|customer.{0,40}audit|SOC\s*2|ISO\s*27001|ISO\s*\/IEC\s*27001|in\s+lieu\s+of\s+(?:an\s+)?audit)/i,
    ],
    default_severity: "warning",
  }),
  presenceSec({
    id: "ADDENDA-004",
    version: "1.3.0",
    name: "Incident-response notification window",
    description:
      "Vendor Security Addendum must specify a notification window for security incidents.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Incident-response notification window missing",
    missing_description:
      "No notification window for security incidents (e.g., 48 hours, 72 hours) was found.",
    explanation:
      "GDPR Art. 33(2) itself requires a processor to notify the controller 'without undue delay', and HIPAA (45 C.F.R. § 164.410) requires notice 'without unreasonable delay and in no case later than 60 calendar days'; a fixed window is best practice, not a regulatory requirement.",
    recommendation:
      "Specify a window: e.g., 'Vendor shall notify Customer within 48 hours of confirming a security incident affecting Customer Data.'",
    present_patterns: [
      new RegExp(
        String.raw`(within\s+${PERIOD_COUNT}\s+(?:hours?|days?)|not?\s+later\s+than\s+${PERIOD_COUNT}\s+(?:hours?|days?))\b[^.]{0,160}(?:incident|breach|notif)`,
        "i",
      ),
      // The window is as often written "in no EVENT later than forty-eight
      // (48) hours" — with "event", a spelled count, and the digit in a
      // parenthetical — none of which the digit-only forms above reach.
      new RegExp(
        String.raw`(?:within|no\s+(?:event\s+)?later\s+than)\s+[^.]{0,20}?${PERIOD_COUNT}\s*(?:calendar\s+|business\s+)?(?:hours?|days?)\b[^.]{0,160}(?:incident|breach|notif)`,
        "i",
      ),
      // The canonical clause puts the notification trigger BEFORE the window —
      // "notify Customer of any Security Incident within seventy-two (72) hours"
      // — where both patterns above (which require incident/breach/notif to
      // FOLLOW the window) miss even the plain digit form. Anchor on a
      // notification verb preceding the numeric window, within one sentence.
      new RegExp(
        String.raw`notif\w*[^.]{0,160}(?:within|no\s+(?:event\s+)?later\s+than)\s+[^.]{0,25}?${PERIOD_COUNT}\s*(?:calendar\s+|business\s+)?(?:hours?|days?)\b`,
        "i",
      ),
    ],
    default_severity: "warning",
  }),
  presenceSec({
    id: "ADDENDA-005",
    name: "Vulnerability-disclosure handling",
    description:
      "Vendor Security Addendum should state how it handles externally-reported vulnerabilities.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Vulnerability-disclosure handling missing",
    missing_description:
      "No vulnerability-disclosure / coordinated-disclosure / bug-bounty policy reference was found.",
    explanation:
      "A documented disclosure pathway materially reduces the time-to-fix for vulnerabilities reported by researchers.",
    recommendation:
      "Reference a vulnerability-disclosure policy (e.g., 'Vendor maintains a coordinated vulnerability disclosure policy and acknowledges reports within 5 business days.').",
    present_patterns: [
      /(vulnerability\s+disclosure|coordinated\s+disclosure|bug\s+bounty|responsible\s+disclosure|VDP\b)/i,
    ],
    default_severity: "info",
  }),
  presenceSec({
    id: "ADDENDA-006",
    version: "1.2.0",
    name: "Secure-development-lifecycle reference",
    description:
      "Vendor Security Addendum should reference a secure-development-lifecycle (SDLC) program.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "SDLC reference missing",
    missing_description:
      "No reference to a secure-development-lifecycle (SDLC), SAST/DAST, or code-review program was found.",
    explanation:
      "An SDLC program is the practitioner-accepted way to ensure vulnerabilities are caught before code reaches production.",
    recommendation:
      "Reference: e.g., 'Vendor maintains a secure-development-lifecycle program including SAST, DAST, and peer code review prior to production deployment.'",
    present_patterns: [
      /(secure[- ]development\s+lifecycle|\bSDLC\b|\bSAST\b|\bDAST\b|secure\s+coding\s+(?:standards|practices)|code\s+review)/i,
      // SAST / DAST are routinely spelled out ("static / dynamic application
      // security testing"), and SDLC programs are described with adjacent
      // controls the abbreviation list missed: software composition analysis,
      // threat modeling, and peer review of code (scoped to the security
      // addendum, so "peer review" here is code review).
      /static\s+(?:and\s+dynamic\s+)?application\s+security\s+testing|dynamic\s+application\s+security\s+testing|software\s+composition\s+analysis|threat\s+model\w*|peer\s+review/i,
    ],
    default_severity: "info",
  }),
  presenceSec({
    id: "ADDENDA-007",
    name: "Data-classification mapping",
    description:
      "Vendor Security Addendum should state how Customer Data is classified and the controls that follow.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Data-classification mapping missing",
    missing_description:
      "No data-classification / tiering / sensitivity-labeling scheme was found.",
    explanation:
      "Without classification, all Customer Data is implicitly treated at the same (often lower) tier.",
    recommendation:
      "Add: e.g., 'Customer Data containing personal data is classified as Confidential and receives the controls in Schedule X.'",
    // v1.1.0: the rule's own advice — "Customer Data … is classified as
    // Confidential" — did not match: the pattern read the noun ("data
    // classification") and the active verb ("classify data as"), not the
    // passive every such clause is written in.
    version: "1.1.0",
    present_patterns: [
      /(data\s+classification|sensitivity\s+(?:label|tier)|confidential\s+tier|classify\s+(?:customer\s+data|data\s+as))/i,
      /\bdata\b[^.]{0,80}?\b(?:is|are|shall\s+be|will\s+be|must\s+be)\s+classified\s+as\b/i,
    ],
    default_severity: "info",
  }),
  presenceSec({
    id: "ADDENDA-008",
    name: "Encryption standards named (FIPS 140-3 / AES-256)",
    description:
      "Vendor Security Addendum should name encryption standards (FIPS 140-3 / AES-256 / TLS 1.2+).",
    citation: "FIPS 140-3",
    missing_title: "Named encryption standards missing",
    missing_description:
      "No named encryption standard (FIPS 140-3 / AES-256 / TLS 1.2 or 1.3) was found.",
    explanation:
      "Generic 'encryption' is unauditable; named standards are the practitioner-accepted contract anchor.",
    recommendation:
      "Name the standards: e.g., 'AES-256 at rest, TLS 1.2 or 1.3 in transit, FIPS 140-3 validated modules where applicable.'",
    present_patterns: [/(FIPS\s*140[- ]?[23]|AES[- ]?256|TLS\s*1\.[23])/i],
    default_severity: "warning",
  }),
  presenceSec({
    id: "ADDENDA-009",
    version: "1.1.0",
    name: "Penetration-test cadence stated",
    description: "Vendor Security Addendum should state pen-test cadence.",
    citation: "NIST SP 800-53 (consensus practice)",
    missing_title: "Penetration-test cadence missing",
    missing_description: "No penetration-testing cadence was found.",
    explanation: "Annual third-party pen tests are the practitioner-accepted baseline for SaaS.",
    recommendation:
      "State the cadence: e.g., 'Vendor commissions an independent penetration test at least annually and remediates critical findings within 30 days.'",
    present_patterns: [
      // "quarter\w+" required a suffix, so it matched "quarterly" / "quarters"
      // but not a bare "every quarter" cadence — the sibling "annual\w*" allows
      // the zero-suffix form, so quarter should too. Use "quarter\w*".
      // The gap holds the SCOPE of the test — "a penetration test of the
      // environment used to deliver the Services (as defined in Section 1) at
      // least annually" — and a defined term carrying its own back-reference,
      // which is ordinary drafting, ran the sentence past eighty characters.
      new RegExp(
        String.raw`(penetration\s+test\w*|pen[- ]test\w*)[^.]{0,140}(?:annual\w*|annually|quarter\w*|every\s+${PERIOD_COUNT}\s+(?:months?|years?))`,
        "i",
      ),
      /(annual\w*|annually|quarter\w*)[^.]{0,40}(?:penetration\s+test|pen[- ]test)/i,
    ],
    default_severity: "info",
  }),

  // ────────────────────────────────────────────────────────────────
  // AI Addendum (ADDENDA-010..016)
  // ────────────────────────────────────────────────────────────────
  presenceAi({
    id: "ADDENDA-010",
    version: "1.1.0",
    name: "AI definitions present",
    description:
      "AI Addendum must define the core terms (Generative AI, Foundation Model, Output, Training Data).",
    citation: "NIST AI RMF (consensus practice, not statute)",
    missing_title: "AI definitions missing",
    missing_description:
      "Core AI terms (Generative AI, Foundation Model, Output, Training Data) were not all defined.",
    explanation:
      "Definitions anchor every other AI-addendum obligation; without them, key terms are ambiguous.",
    recommendation:
      "Define: Generative AI, Foundation Model (or Large Language Model), Output, and Training Data.",
    present_patterns: [
      /(generative\s+AI|foundation\s+model|large\s+language\s+model|\bLLM\b)/i,
      new RegExp(String.raw`(\b)(Output|Outputs)\b.{0,40}(?:${DEFINITION_VERB})`, "i"),
      /training\s+data/i,
    ],
    default_severity: "warning",
  }),
  languageAi({
    id: "ADDENDA-011",
    version: "1.3.0",
    name: "Prohibited use: training on customer data without opt-in",
    description:
      "Flags an AI Addendum that permits training on customer data without an explicit opt-in.",
    citation: "FTC enforcement actions on AI claims (consensus practice, not statute)",
    bad_title: "Training on customer data without opt-in",
    bad_description:
      "AI Addendum appears to allow vendor to train its models on Customer Data without an explicit opt-in.",
    explanation:
      "The FTC has warned that quietly or retroactively changing terms to permit AI training may be unfair or deceptive (2024), and has ordered deletion of models trained on improperly obtained data; no FTC rule requires opt-in consent for training on business customer data.",
    recommendation:
      "Require an explicit, affirmative opt-in for training on Customer Data as a contractual protection.",
    // v1.1.0 required the "may use Customer Data … to train" order and missed
    // the reversed "may train its models ON Customer Data" and the passive
    // "Customer Data may be used to train". Because those broader forms could
    // also match a compliant opt-in / prohibition clause, this version adds the
    // exclude_if guards the rule previously did without.
    bad_patterns: [
      /(?:may\s+use|will\s+use|reserves?\s+the\s+right\s+to\s+use)\s+(?:Customer\s+Data|your\s+data|content).{0,160}(?:to\s+train|for\s+training|to\s+(?:fine[-\s]?tune|fine[-\s]?tuning)|for\s+fine[-\s]?tuning|to\s+improve\s+(?:our\s+)?(?:models?|AI))/is,
      /(?:opt[- ]out\s+(?:basis|default)|unless\s+(?:you\s+)?opt\s+out)[^.]{0,160}(?:train|training|AI\s+model)/is,
      /(?:may|will|shall|must|can|reserves?\s+the\s+right\s+to)\b[^.]{0,30}\btrain\b[^.]{0,60}\b(?:on\s+)?(?:Customer\s+Data|your\s+data|your\s+content)/is,
      /(?:Customer\s+Data|your\s+data|your\s+content)\b[^.]{0,40}\b(?:used?|processed)\b[^.]{0,50}(?:to\s+train|for\s+training|to\s+(?:fine[-\s]?tune|improve)\b[^.]{0,20}(?:models?|\bAI\b))/is,
    ],
    exclude_if: [
      /\bopt[- ]?in\b/i,
      /\bnot\s+(?:be\s+)?(?:use|used|using|train|trained|training|process|processed)\b/i,
      /\bwith\s+(?:the\s+)?(?:customer['’]?s?\s+)?(?:prior\s+|explicit\s+|affirmative\s+|written\s+)?(?:consent|authori[sz]ation|permission)\b/i,
    ],
    default_severity: "critical",
  }),
  presenceAi({
    id: "ADDENDA-012",
    version: "1.3.0",
    name: "AI transparency: features + default state + hosting",
    description:
      "AI Addendum should disclose which features use AI, whether on by default or opt-in, and whether the model is on-prem or third-party-hosted.",
    citation: "EU AI Act (Art. 50 transparency)",
    missing_title: "AI transparency disclosures missing",
    missing_description:
      "AI feature inventory + on-by-default-vs-opt-in + on-prem-vs-third-party-model disclosures not all present.",
    explanation:
      "EU AI Act Article 50 (applicable from August 2, 2026) requires telling people they are interacting with an AI system and labeling certain synthetic content; it does not require a B2B addendum to inventory AI features. The FTC Act has no general AI-disclosure requirement; it prohibits deceptive claims and omissions.",
    recommendation:
      "List the AI features, their default-on / opt-in status, and the model host (on-prem vs OpenAI / Anthropic / Google / etc.).",
    present_patterns: [
      /(AI\s+features?|AI\s+functions?|generative\s+features?)/i,
      /(on\s+by\s+default|opt[- ]in|opt[- ]out|enabled\s+by\s+default)/i,
      /\b(third[- ]party\s+(?:provider|model|host)|on[- ]prem|on[- ]premises|self[- ]hosted)/i,
    ],
    default_severity: "warning",
  }),
  presenceAi({
    id: "ADDENDA-013",
    name: "IP ownership of AI outputs",
    description: "AI Addendum must allocate IP ownership of Outputs.",
    citation: "NIST AI RMF (consensus practice, not statute)",
    missing_title: "IP ownership of AI Outputs unallocated",
    missing_description:
      "No clause allocates IP ownership of Outputs as between Customer and Vendor.",
    explanation:
      "Output ownership is a frequent dispute and varies materially across vendors; allocation must be explicit.",
    recommendation:
      "Allocate explicitly: e.g., 'As between the parties, Customer owns Outputs to the extent permitted by law; Vendor retains its models and tooling.'",
    present_patterns: [
      /(Output\w*).{0,40}(?:owns?|own|owned\s+by|title\s+to)/i,
      /(?:owns?|own|owned\s+by).{0,40}Output\w*/i,
    ],
    default_severity: "warning",
  }),
  presenceAi({
    id: "ADDENDA-014",
    name: "AI output warranty disclaimer + human-review obligation",
    description:
      "AI Addendum should disclaim warranties on AI outputs (hallucination risk) and obligate human review for high-stakes uses.",
    citation: "NIST AI RMF (consensus practice, not statute)",
    missing_title: "AI hallucination disclaimer / human-review obligation missing",
    missing_description:
      "No hallucination-risk acknowledgment or human-review obligation for high-stakes outputs was found.",
    explanation:
      "Practitioner posture is: AI outputs are not fit for legal / medical / financial advice without human review.",
    recommendation:
      "Add: 'Outputs are provided as-is and may contain inaccuracies; Customer is responsible for human review prior to use for legal, medical, or financial decisions.'",
    present_patterns: [
      /(hallucinat\w+|inaccurate\s+output|not\s+fit\s+for|not\s+(?:professional|legal|medical|financial)\s+advice)/i,
      /human\s+(?:review|oversight|in\s+the\s+loop)/i,
    ],
    default_severity: "info",
  }),
  presenceAi({
    id: "ADDENDA-015",
    version: "1.2.0",
    name: "AI subprocessor disclosure",
    description: "AI Addendum should disclose AI subprocessors (OpenAI, Anthropic, Google, etc.).",
    citation: "GDPR Article 28(2) (subprocessor authorisation)",
    missing_title: "AI subprocessor disclosure missing",
    missing_description: "No AI-subprocessor list (named or by URL) was found.",
    explanation:
      "When AI features are powered by a third-party model provider, GDPR Art. 28(2) requires authorisation and disclosure.",
    recommendation:
      "List AI subprocessors by name (e.g., OpenAI, Anthropic, Google, Cohere) or reference a maintained URL.",
    present_patterns: [
      /(OpenAI|Anthropic|Google\s+(?:Gemini|Vertex)|Cohere|Mistral|Hugging\s*Face|Azure\s+OpenAI|AWS\s+Bedrock)/i,
      /(AI\s+sub[- ]?processors?|model\s+sub[- ]?processors?|AI\s+vendors?)/i,
      // "disclose any third-party AI PROVIDERS or subprocessors" — "AI
      // providers" and a "disclose … subprocessors" clause in the AI context.
      /AI\s+(?:providers?|models?\s+providers?|service\s+providers?)/i,
      // "MODEL PROVIDER" is the current term of art for OpenAI / Anthropic /
      // Google, and none of the spellings above reach it. The match is the
      // disclosure OBLIGATION, not the noun: an addendum that says "the
      // parties have elected not to include a schedule IDENTIFYING THE
      // THIRD-PARTY MODEL PROVIDERS" names them only to say it does not list
      // them, and a bare-noun pattern read that as the disclosure itself.
      /\b(?:shall|will|must|agrees?\s+to)\b[^.]{0,80}?\b(?:identify|identifies|disclose|discloses|list|lists|name|names)\b[^.]{0,60}?\b(?:model|foundation[- ]model|LLM|AI)\s+providers?\b/i,
      /disclose\w*[^.]{0,60}?\b(?:third[- ]party\s+)?(?:AI\s+)?sub-?processors?\b/i,
    ],
    default_severity: "warning",
    denied_if: expressDenial(String.raw`(?:ai\s+)?sub.?processors?`),
    denied_title: "AI subprocessor disclosure expressly denied",
    denied_description:
      "The addendum states that AI subprocessors are not disclosed, so the customer cannot assess or object to the model providers handling its data.",
  }),
  presenceAi({
    id: "ADDENDA-016",
    version: "1.1.0",
    name: "Deletion of fine-tuning data on termination",
    description:
      "AI Addendum should obligate deletion of fine-tuning / training data on termination.",
    citation: "GDPR Art. 17 (right to erasure)",
    missing_title: "Fine-tuning data deletion-on-termination missing",
    missing_description:
      "No obligation to delete fine-tuning / training data on termination was found.",
    explanation:
      "Without deletion, Customer Data can persist in vendor model weights indefinitely.",
    recommendation:
      "Add: 'On termination, Vendor shall delete all fine-tuning datasets derived from Customer Data within 30 days; trained model weights derived from Customer Data shall be deleted within 90 days.'",
    present_patterns: [
      /(delete\s+(?:fine[- ]tun\w+|training)\s+data|fine[- ]tun\w+\s+(?:data|datasets?)[^.]{0,80}(?:delet|destroy)|model\s+weights?[^.]{0,80}(?:delet|destroy))/i,
      // The obligation is as often to delete the fine-tuned MODEL itself —
      // "delete Customer Data and any fine-tuned Model derived from Customer
      // Data" — not just the fine-tuning data or the model weights.
      /(?:delet|destroy)\w*[^.]{0,60}?\bfine[- ]tun\w+\s+model|\bfine[- ]tun\w+\s+model[^.]{0,80}(?:delet|destroy)/i,
    ],
    default_severity: "warning",
    denied_if: expressDenial(
      String.raw`fine.?tun\w*[^.]{0,30}?(?:data|deletion)|deletion\s+of\s+fine.?tun\w*`,
    ),
    denied_title: "Fine-tuning data deletion expressly disclaimed",
    denied_description:
      "The addendum states that fine-tuning data derived from customer data is not deleted on termination, so the customer's data persists in the model indefinitely.",
  }),

  // ────────────────────────────────────────────────────────────────
  // EULA (ADDENDA-017..018)
  // ────────────────────────────────────────────────────────────────
  presenceEula({
    id: "ADDENDA-017",
    version: "1.3.0",
    name: "License grant scope + prohibited uses",
    description: "EULA must include an explicit license grant scope and prohibited-uses clause.",
    citation: "EU Digital Content Directive 2019/770",
    missing_title: "License grant scope / prohibited uses missing",
    missing_description: "No license grant or prohibited-uses enumeration was found.",
    explanation:
      "An EULA without an explicit grant defaults to copyright law's narrow defaults; without prohibited uses, abuse vectors are unaddressed.",
    recommendation:
      "State the grant ('non-exclusive, non-transferable, revocable license to use the Software'); enumerate prohibited uses (reverse engineer, sublicense, competitive benchmarking).",
    present_patterns: [
      /\b(non[- ]?exclusive|non[- ]?transferable|(?:ir)?revocable)\s+licen[cs]e/i,
      /(?:may\s+not|(?:shall|will|must)\s+not|prohibited\s+from)\s+(?:reverse\s+engineer|decompile|disassemble|sub-?licen[cs]e)/i,
    ],
    default_severity: "warning",
  }),
  presenceEula({
    id: "ADDENDA-018",
    name: "EU consumer-law minimums (Digital Content Directive)",
    description:
      "EULAs distributed in the EU should reference Digital Content Directive 2019/770 minimums (conformity, defects, remedies).",
    citation: "EU Digital Content Directive 2019/770",
    missing_title: "EU consumer-law minimums missing",
    missing_description:
      "No reference to EU consumer-law minimums (Digital Content Directive 2019/770 or CRD 2011/83) was found.",
    explanation: "EU consumer law cannot be contracted around for consumer-facing EULAs.",
    recommendation:
      "Add: 'Nothing in this EULA limits the consumer rights conferred by Directive (EU) 2019/770 on digital content or Directive 2011/83/EU on consumer rights.'",
    present_patterns: [
      /(Digital\s+Content\s+Directive|Directive\s+\(?EU\)?\s*2019\/770|Consumer\s+Rights\s+Directive|Directive\s+2011\/83)/i,
      /(consumer\s+rights\s+(?:cannot\s+be|are\s+not)\s+(?:limited|waived))/i,
    ],
    default_severity: "info",
  }),

  // ────────────────────────────────────────────────────────────────
  // SaaS Terms of Service (ADDENDA-019)
  //
  // Renamed from "FTC Click-to-Cancel alignment". The FTC's 2024
  // amendments to the Negative Option Rule — the click-to-cancel rule —
  // were vacated in their entirety by the Eighth Circuit in July 2025,
  // never took effect, and Part 425 has since been recodified to its
  // pre-2024 text covering prenotification plans only. The check is
  // unchanged and still worth running; what changed is the authority it
  // may honestly claim. ROSCA and the state automatic-renewal statutes
  // are live law and impose the substance directly.
  // ────────────────────────────────────────────────────────────────
  presenceTos({
    id: "ADDENDA-019",
    version: "1.1.0",
    name: "Cancellation parity with signup (ROSCA / state ARLs)",
    description:
      "Consumer SaaS Terms of Service should let a subscriber cancel by a mechanism at least as simple as the one used to subscribe.",
    citation: "ROSCA 15 U.S.C. § 8403",
    missing_title: "Cancellation-parity clause missing",
    missing_description:
      "No clause states that cancellation is available by a mechanism at least as simple as signup (ROSCA § 8403 / state automatic-renewal laws).",
    explanation:
      "ROSCA (15 U.S.C. § 8403(3)) requires a simple mechanism to stop recurring charges, and California, New York, and other state automatic-renewal laws require cancellation in the same medium as enrollment — so phone-only cancellation of an online signup is exposed. The FTC's 2024 click-to-cancel rule would have said this expressly, but it was vacated in July 2025 and never took effect; the obligation comes from the statutes, which are unaffected.",
    recommendation:
      "Add: 'You may cancel your subscription using the same method you used to subscribe (e.g., online via your account).'",
    present_patterns: [
      /(click[- ]to[- ]cancel|cancel\s+(?:online|at\s+any\s+time)|cancel\w+\s+(?:through|via)\s+(?:your\s+account|the\s+website)|easy\s+cancellation)/i,
      /(ROSCA|Restore\s+Online\s+Shoppers)/i,
      // The mechanism words rarely sit adjacent to "cancel": "you may cancel
      // your subscription at any time through your account settings by clicking
      // 'Cancel Subscription'" states self-service cancellation with the object between.
      /cancel[^.]{0,50}?\b(?:at\s+any\s+time|through\s+(?:your\s+)?account|via\s+(?:your\s+)?account|in\s+(?:your\s+)?account\s+settings|online)\b/i,
      /clicking\s+["“'’]?\s*cancel/i,
    ],
    default_severity: "warning",
  }),

  // ────────────────────────────────────────────────────────────────
  // Privacy Policy Lint (ADDENDA-020)
  // ────────────────────────────────────────────────────────────────
  presencePrivacy({
    id: "ADDENDA-020",
    name: "Required privacy disclosures (CCPA + GDPR + COPPA)",
    description:
      "Privacy policy should contain CCPA § 1798.130 / GDPR Art. 13–14 / COPPA disclosures where applicable.",
    citation: "CCPA § 1798.130",
    missing_title: "Required privacy disclosures missing",
    missing_description:
      "Required privacy-policy disclosures (CCPA categories of personal information / GDPR Art. 13–14 lawful basis / COPPA child-data disclosures) were not all detected.",
    explanation:
      "Privacy-Policy-Lint does not opine on goodness; it verifies the regulator-required disclosures are present so a reviewer can audit alignment.",
    recommendation:
      "Include: categories of personal information collected, sources, purposes, third-party sharing, retention, lawful basis (GDPR), data-subject rights, COPPA child-data provisions where applicable.",
    present_patterns: [
      /(categor\w+\s+of\s+personal\s+information|categories\s+of\s+sources|personal\s+information\s+(?:we\s+collect|categories))/i,
      /(lawful\s+basis|legitimate\s+interest|consent|legal\s+obligation)/i,
      /(right\s+to\s+(?:access|delete|portability|opt[- ]out|object)|data[- ]subject\s+rights)/i,
    ],
    default_severity: "warning",
  }),
];

if (ADDENDA_RULES.length !== 20) {
  throw new Error(`Addenda ruleset must export exactly 20 rules; got ${ADDENDA_RULES.length}`);
}
