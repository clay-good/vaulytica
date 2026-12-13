/**
 * v5 sub-domain A″ — US digital and consumer commercial families
 * (spec-v45.md §6.A2).
 *
 * Eight families whose governing text is consumer-protection law rather
 * than the UCC: ROSCA and the state automatic-renewal statutes, the FTC
 * Act § 5 assent and disclosure line, state lottery statutes, and the
 * contract-formation cases that decide whether a browsewrap binds anyone
 * at all. Rule ids continue the COMM namespace at 201.
 */

import type { Rule } from "../../finding.js";
import { pack } from "./_pack.js";
import { agency, cfr, expressDenial, practice, stateLaw, ucc, usc } from "./_helpers.js";
import { PERIOD_COUNT } from "../../../extract/counts.js";
import { AMOUNT_IN_WORDS, CURRENCY_MARK } from "../../../extract/amounts.js";

const C = "commercial";

// ── Website terms of use ────────────────────────────────────────────
const WEBSITE_TOU = pack("website-terms-of-use", C, [
  {
    id: "COMM-201",
    name: "Assent mechanism identified",
    cite: practice(
      "online-assent",
      "clickwrap versus browsewrap assent in US contract-formation cases",
    ),
    ver: "1.2.0",
    pat: [
      // "you agree to BE BOUND BY these Terms" is the commoner spelling, and
      // the browsewrap recital names the WEBSITE (or the app, or the platform)
      // at least as often as "the site" — and names it after a compound verb,
      // "By accessing or using …". Both patterns required an adjacency no real
      // terms page keeps, so a document whose first substantive sentence IS
      // the assent mechanism was reported at `critical` as stating none.
      /(by\s+(clicking|checking|creating\s+an\s+account|registering)|you\s+agree\s+to\s+(be\s+bound\s+by\s+)?(these|this|the)\s+terms)/i,
      /(by\s+(using|accessing|visiting|browsing|continuing\s+to\s+use)(\s+or\s+\w+)?\s+(the\s+|this\s+|our\s+)?(site|website|service|platform|application|app)\b|constitutes?\s+(your\s+)?acceptance)/i,
    ],
    why: "Courts generally enforce clickwrap; browsewrap is enforced only where the user had actual or constructive notice of the terms (Nguyen v. Barnes & Noble, 763 F.3d 1171 (9th Cir. 2014)). Terms that state no assent mechanism at all are the weakest position of the three: there is no record that any user ever agreed.",
    fix: "State the assent mechanism, and back it with an interface that requires an affirmative act (checkbox or button) adjacent to a conspicuous link to these terms.",
    sev: "critical",
  },
  {
    id: "COMM-202",
    // 1.0.1 — written as a synonym OR, but the modification right and the notice to users are distinct pillars; `notice` alone is in every notices clause. The check could not
    // fire on any realistic document.
    // 1.1.0 — "We may ALSO change these Terms" is the same sentence with one
    // adverb in it, and the adjacency could not read it. The modification verb
    // takes up to two intervening words now, and the synonym set matches the
    // one the fix recommends.
    ver: "1.1.0",
    name: "Unilateral modification and notice to users",
    cite: practice(
      "unilateral-modification",
      "illusory-promise problem in unilateral online modification clauses",
    ),
    pat: [
      /(we\s+may\s+(\w+\s+){0,2}?(modify|change|update|revise|amend)\s+(these|this|the)\s+terms|reserve\s+the\s+right\s+to\s+(modify|change|update|revise|amend))/i,
      /(notice|notify|posting\s+the\s+(revised|updated)|effective\s+date)/i,
    ],
    all: true,
    why: "A right to change terms at any time without notice has been held illusory, taking the arbitration clause down with it in several circuits. Notice plus a prospective effective date is what saves the clause.",
    fix: "State that changes take effect only prospectively after notice, describe the notice method, and state that continued use after the effective date is acceptance.",
  },
  {
    id: "COMM-203",
    name: "DMCA agent designation and takedown procedure",
    cite: usc("17", "512", "DMCA — limitations on liability relating to material online"),
    pat: [
      /(digital\s+millennium|dmca|17\s+u\.?s\.?c\.?\s*§?\s*512)/i,
      /(designated\s+agent|copyright\s+agent|notice\s+of\s+(claimed\s+)?infringement|counter-?notice)/i,
    ],
    why: "§ 512(c) safe harbor is available only to a service provider that has designated an agent with the Copyright Office and published the contact information. Sites hosting user content without it have no safe harbor.",
    fix: "Publish the designated agent's name and contact details, describe the § 512(c)(3) notice elements and the counter-notice procedure, and state the repeat-infringer policy.",
    when: [/(user[- ](generated|submitted)\s+content|upload|post\s+content|submissions)/i],
    sev: "critical",
  },
  {
    id: "COMM-204",
    // 1.2.0: "submissions" satisfied the check, and so did a license the SITE
    // grants the user. It now asks for the user's grant. The gate reads
    // permission to post, because "do not upload malware" is not user content.
    ver: "1.2.0",
    name: "User-content license scope",
    cite: practice("ugc-license", "user-generated content licenses in online terms"),
    pat: [
      /\b(?:you|users?)\s+(?:(?:hereby|automatically|irrevocably)\s+|agree\s+to\s+)?grants?\b/i,
      /\blicen[cs]e\s+to\s+(?:host|store|use|reproduce|display|publish)\b[^.]{0,80}\b(?:your|user)[-\s]+content\b/i,
    ],
    why: "Without a license, a platform has no right to display, cache, or transcode what users post. Overbroad grants — perpetual, sublicensable, for any purpose — are the recurring source of user backlash and state AG attention.",
    fix: "Grant the narrowest license the service needs (host, display, reformat, and promote), state that the user retains ownership, and say what happens to the license on deletion.",
    when: [
      /user[- ](?:generated|submitted)\s+content|post\s+content|submissions/i,
      /\b(?:you|users?)\s+(?:may|can)\s+(?:upload|post|submit)\b|\b(?:content|materials?)\s+(?:that\s+)?you\s+(?:upload|post|submit)\b/i,
    ],
  },
  {
    id: "COMM-205",
    // 2.0.0 — was "Arbitration clause and class waiver conspicuousness", a
    // self-satisfying rule: its when-gate /arbitrat/i also matched pat[0]
    // /arbitrat/i, so any document that opened the check satisfied it and it
    // never fired. Conspicuousness is not something word matching can judge,
    // and the clause's own `why` noted the FAA does not require it. The
    // detectable, non-redundant term it bundled is the class-action waiver:
    // arbitration is now the gate, the waiver is the term the document must
    // carry, and the rule fires when a terms page compels arbitration but is
    // silent on class treatment.
    ver: "2.0.0",
    name: "Class-action waiver accompanying the arbitration clause",
    cite: usc("9", "2", "Federal Arbitration Act — validity of arbitration agreements"),
    // The waiver recognizer is DARK-004's (which answers the same "is a class
    // waiver present?" question), so the two rules agree on what counts as a
    // waiver and COMM-205 never reads a present one as absent. The negative
    // lookbehind keeps "no class action waiver" from satisfying — an express
    // denial of the waiver is an absence COMM-205 should report, not clear.
    pat: [
      /(?<!\b(?:no|without|not)\s)class\s+action\s+waiver|\bwaives?\b[^.]{0,120}(?:class\s+action|collective\s+action|representative\s+action|class\s+arbitration|class-wide)|\bindividual\s+capacity\b[^.]{0,90}?\bnot\s+as\s+(?:a\s+)?(?:plaintiff|class\s+member|representative)\b|\bnot\s+as\s+a\s+(?:plaintiff\s+or\s+)?class\s+member\b|\bon\s+an\s+individual\s+basis\b|class\s+or\s+representative\s+(?:action|proceeding|basis)/i,
    ],
    why: "AT&T Mobility v. Concepcion, 563 U.S. 333 (2011), upholds class-action waivers in consumer arbitration clauses against state unconscionability rules, and most consumer terms pair the two deliberately. An arbitration clause that omits the waiver gives up that protection and invites argument over class and representative claims that an explicit waiver forecloses.",
    fix: "State that claims must be brought in an individual capacity and waive any class, collective, consolidated, or representative proceeding — in arbitration and in court — then add an opt-out window with a stated method.",
    when: [/arbitrat/i],
  },
  {
    id: "COMM-206",
    ver: "1.1.0",
    name: "Disclaimer and liability cap conspicuousness",
    cite: ucc("2-316", "Exclusion or modification of warranties"),
    pat: [
      /\b(as\s+is|disclaim(s|er)?\s+(all|any)\s+warrant|without\s+warrant(y|ies)\s+of\s+any\s+kind)/i,
      /(limitation\s+of\s+liability|(?:shall|will|must)\s+not\s+be\s+liable|aggregate\s+liability)/i,
    ],
    why: "A warranty disclaimer must be conspicuous to be effective, and consequential-damage exclusions are unenforceable where unconscionable. Both usually appear on a consumer page in the same undifferentiated block of body text.",
    fix: "Set the disclaimer and liability limit in conspicuous type in their own headed sections, and carve out the liabilities that cannot be limited under applicable law.",
  },
]);

// ── API terms ───────────────────────────────────────────────────────
const API_TERMS = pack("api-terms", C, [
  {
    id: "COMM-207",
    name: "License scope and permitted use",
    cite: practice("api-license", "license scoping in developer API terms"),
    pat: [
      /(grants?\s+(you|developer)\s+a\s+.{0,60}licen[cs]e|licen[cs]e\s+to\s+(access|use)\s+the\s+api)/i,
      /(permitted\s+use|solely\s+(to|for)|scope\s+of\s+(the\s+)?licen[cs]e)/i,
    ],
    why: "An API's terms are its only enforcement mechanism; the technical interface is not a contract. Without a defined license scope, a developer's competing use is a factual argument, not a breach.",
    fix: "Grant a limited, revocable, non-exclusive, non-transferable license, name the permitted uses, and prohibit reverse engineering, scraping, and building a competing service.",
    sev: "critical",
  },
  {
    id: "COMM-208",
    name: "Rate limits, quotas, and suspension",
    cite: practice("api-limits", "rate limiting and suspension in API terms"),
    pat: [
      /(rate\s+limit|quota|throttl|calls?\s+per\s+(second|minute|day))/i,
      /(suspend|revoke\s+(your\s+)?api\s+key|disable\s+access)/i,
    ],
    why: "Rate limits published only in documentation are not contract terms. When a suspension takes an integration offline, whether the provider had the right turns on what the agreement said.",
    fix: "State that limits are set in the documentation and may change with notice, and describe the grounds, notice, and reinstatement path for suspension.",
  },
  {
    id: "COMM-209",
    ver: "1.1.0",
    name: "Deprecation and breaking-change notice period",
    cite: practice("api-deprecation", "deprecation policies in API terms"),
    pat: [
      /(deprecat|sunset|end\s+of\s+life)/i,
      new RegExp(
        String.raw`(${PERIOD_COUNT}\s+(?:calendar\s+)?(days|months)['’]?\s+notice|advance\s+notice|notice\s+period)`,
        "i",
      ),
    ],
    why: "A developer's whole product can rest on an endpoint. Without a committed deprecation window, the provider can break every integration overnight and be within its rights.",
    fix: "Commit to a stated notice period before breaking changes or endpoint removal, define what counts as a breaking change, and describe the migration support offered.",
  },
  {
    id: "COMM-210",
    // Both halves of its name: either alone is boilerplate.
    all: true,
    ver: "1.1.0",
    name: "End-user data handling and privacy flow-down",
    cite: practice("api-data", "end-user data obligations in API terms"),
    pat: [
      /(end\s+user\s+data|user\s+data\s+(you|developer)\s+(receive|obtain))/i,
      /(privacy\s+policy|consent|delete\s+(the\s+)?data|retention)/i,
    ],
    why: "The provider remains accountable to its own users for what a developer does with data pulled through the API. That accountability is only manageable if the developer's duties are contractual.",
    fix: "Require the developer to publish a privacy policy, obtain the consents its use requires, honor deletion requests, limit retention, and prohibit selling or combining the data.",
  },
  {
    id: "COMM-211",
    name: "Branding and attribution requirements",
    cite: practice("api-branding", "attribution and brand-guideline requirements in API terms"),
    pat: [
      /(brand\s+(guidelines|assets)|attribution|logo)/i,
      /(powered\s+by|display\s+the\s+following|may\s+not\s+(use|imply))/i,
    ],
    why: "Attribution requirements are how a provider preserves trademark control across thousands of integrations, and how it avoids implied endorsement of a developer's product.",
    fix: "State the required attribution, incorporate brand guidelines by link, and prohibit any use implying endorsement, partnership, or affiliation.",
  },
  {
    id: "COMM-212",
    ver: "1.1.0",
    name: "Termination and wind-down of live integrations",
    cite: practice("api-termination", "wind-down obligations on API termination"),
    pat: [
      /\b(terminat|expire)/i,
      /(cease\s+(all\s+)?use|delete\s+(all\s+)?data|wind-?down|transition\s+period)/i,
    ],
    why: "Termination of API terms strands live end users of the developer's product. A wind-down period and a data-deletion duty are what convert an abrupt cutoff into a managed transition.",
    fix: "State the termination grounds and notice, provide a wind-down period for live integrations, and require deletion or return of provider data on termination.",
  },
]);

// ── Data license ────────────────────────────────────────────────────
const DATA_LICENSE = pack("data-license-agreement", C, [
  {
    id: "COMM-213",
    name: "Scope of permitted use and field of use",
    cite: practice("data-license-scope", "field-of-use scoping in data licenses"),
    pat: [
      /(licensed\s+data|the\s+data\s+(may|(?:shall|will|must))\s+be\s+used)/i,
      /(permitted\s+(use|purpose)|field\s+of\s+use|internal\s+business\s+purposes)/i,
    ],
    why: "Data licenses are priced by use, so the boundary between internal analytics, customer-facing product, and resale is the whole commercial bargain.",
    fix: "Define the permitted use precisely — internal analysis, embedding in a product, or redistribution — and state which uses require a separate license.",
    sev: "critical",
  },
  {
    id: "COMM-214",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.1.0",
    name: "Derived data and model-training rights",
    cite: practice("derived-data", "derived data and AI training rights in data licenses"),
    pat: [
      /(derived\s+data|derivative\s+works?\s+of\s+the\s+data|insights\s+derived)/i,
      /(train(ing)?\s+(any\s+)?(machine\s+learning|model|artificial\s+intelligence)|model[-\s]+training)/i,
    ],
    why: "Whether a licensee may train a model on licensed data, and who owns the model and its outputs, is now the most contested term in data licensing. Silence guarantees a dispute.",
    fix: "Define derived data, state whether training AI or ML models is permitted, and allocate ownership of the trained model, its weights, and its outputs.",
    sev: "critical",
  },
  {
    id: "COMM-215",
    ver: "1.1.0",
    name: "Redistribution and sublicensing",
    cite: practice("data-redistribution", "redistribution controls in data licenses"),
    pat: [
      /(redistribut|resell|sub-?licen[cs]e)/i,
      /(may\s+not|(?:shall|will|must)\s+not|prohibited|only\s+with\s+(the\s+)?prior\s+written)/i,
    ],
    why: "A dataset's value collapses if a licensee can pass it on. Redistribution controls also carry the licensor's own upstream obligations to its sources.",
    fix: "Prohibit redistribution and sublicensing except as expressly permitted, and state the form in which any permitted downstream delivery may occur (aggregated, de-identified, or capped).",
  },
  {
    id: "COMM-216",
    // Both halves of its name: either alone is boilerplate.
    all: true,
    ver: "1.1.0",
    name: "Source warranties and right to license",
    cite: practice("data-provenance", "provenance warranties in data licenses"),
    pat: [
      /(right(s)?\s+to\s+(grant|licen[cs]e)|owns\s+or\s+has\s+the\s+right)/i,
      /(lawfully\s+(collected|obtained)|consent|provenance|source\s+of\s+the\s+data)/i,
    ],
    why: "A licensee inherits the licensor's collection defects — scraped content, unconsented personal data, third-party terms breached upstream. The rights warranty is the only backstop.",
    fix: "Warrant that the licensor owns or has the right to license the data and collected it lawfully, and back it with an IP and privacy indemnity.",
  },
  {
    id: "COMM-217",
    ver: "1.1.0",
    name: "Attribution and audit obligations",
    cite: practice("data-audit", "attribution and audit rights in data licenses"),
    pat: [
      /(attribut|credit\s+the\s+source|cite\s+the\s+data)/i,
      /\b(audit|usage\s+report|records\s+of\s+use|inspect)/i,
    ],
    why: "Usage-based data licenses are unenforceable in practice without records and an audit right; attribution is often required by the licensor's own upstream sources.",
    fix: "State the required attribution and the licensee's obligation to keep usage records, with an audit right, notice period, and cost-shifting for material under-reporting.",
  },
  {
    id: "COMM-218",
    name: "Post-termination deletion versus perpetual rights",
    cite: practice("data-termination", "post-termination data rights"),
    pat: [
      /(upon\s+(termination|expiration)|after\s+termination)/i,
      /(delete|destroy|return\s+the\s+data|perpetual\s+(licen[cs]e|right)|retain)/i,
    ],
    why: "Data cannot be un-learned. Whether a licensee must delete, may keep derived outputs, or holds a perpetual right in what it already built has to be resolved before termination, not after.",
    fix: "State what must be deleted, what may be retained (backups, aggregated outputs, trained models), and certify deletion within a stated period.",
  },
]);

// ── Loyalty program ─────────────────────────────────────────────────
const LOYALTY = pack("loyalty-program-terms", C, [
  {
    id: "COMM-219",
    ver: "1.2.0",
    name: "Points expiration and forfeiture",
    cite: stateLaw(
      "loyalty-points",
      "expiration and forfeiture limits applied to loyalty points and stored value",
      "https://www.law.cornell.edu/wex/gift_card",
    ),
    pat: [/\b(expir|forfeit)/i, /\b(points|rewards|miles|programme?\s+currency)/i],
    all: true,
    why: "Several state gift-card and unclaimed-property statutes reach loyalty currency where it was purchased rather than earned. Undisclosed expiration is also the classic UDAP theory.",
    fix: "Disclose the expiration rule and the inactivity period that triggers it, state whether purchased points expire, and describe the notice given before forfeiture.",
  },
  {
    id: "COMM-220",
    name: "Unilateral devaluation and program termination",
    cite: practice("loyalty-devaluation", "unilateral modification of loyalty program value"),
    pat: [
      /(modify|change|discontinue|terminate)\s+(the\s+)?programme?/i,
      /(at\s+any\s+time|without\s+notice|in\s+our\s+(sole\s+)?discretion|with\s+notice)/i,
    ],
    why: "Devaluation is the most common consumer complaint in loyalty programs, and litigation turns on whether the terms reserved the right and gave notice. An unreserved devaluation is a breach.",
    fix: "Reserve the right to modify earning and redemption rates prospectively, commit to advance notice, and state what happens to accrued points on program termination.",
  },
  {
    id: "COMM-221",
    ver: "1.1.0",
    name: "Redemption mechanics and blackout limits",
    cite: practice("loyalty-redemption", "redemption terms in loyalty programs"),
    pat: [
      /\b(?:redeem|redemption)/i,
      /(blackout|availability|restrictions|capacity\s+controlled)/i,
    ],
    why: "A points balance is worthless if redemption is discretionary. The disclosed mechanics are what makes the program currency a benefit rather than a marketing statement.",
    fix: "Describe the redemption process, the value or award chart, and any blackout dates, capacity controls, or minimum balances.",
  },
  {
    id: "COMM-222",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.2.0",
    name: "Gift-card and stored-value law interaction",
    cite: cfr(
      "12",
      "1005.20",
      "Regulation E — gift cards; loyalty, award and promotional cards excluded (§ 1005.20(b)(4))",
    ),
    pat: [
      /(no\s+cash\s+value|not\s+redeemable\s+for\s+cash|have\s+no\s+monetary\s+value)/i,
      /(gift[-\s]+card|stored[-\s]+value|prepaid)/i,
    ],
    why: "The federal gift-card provisions exclude loyalty, award and promotional cards (12 C.F.R. § 1005.20(b)(4)); any stored-value treatment of purchased points arises under state gift-card and unclaimed-property law, which can pull in expiration limits and escheat duties. The 'no cash value' recital is the standard defense against that characterization.",
    fix: "State that points have no cash value, are not property, and are not transferable, and confirm the treatment of any points purchased for money.",
  },
  {
    id: "COMM-223",
    ver: "1.1.0",
    name: "Account closure and transfer on death",
    cite: practice("loyalty-account", "account closure and inheritance of loyalty balances"),
    pat: [
      /(close\s+(your\s+)?account|account\s+(closure|termination)|inactive\s+account)/i,
      /\b(death|estate|transfer\s+(of\s+)?points|non-?transferable)/i,
    ],
    why: "Whether a balance survives account closure or the member's death is a routine consumer question that most programs answer nowhere, and a growing subject of state legislation.",
    fix: "State the grounds for account closure, whether points survive it, and the program's position on transfer to an estate.",
  },
]);

// ── Sweepstakes ─────────────────────────────────────────────────────
const SWEEPSTAKES = pack("sweepstakes-official-rules", C, [
  {
    id: "COMM-224",
    name: "No-purchase-necessary statement and alternate method of entry",
    cite: stateLaw(
      "lottery",
      "the three-element lottery prohibition (prize, chance, consideration) every state enacts",
      "https://www.law.cornell.edu/wex/lottery",
    ),
    pat: [
      /no\s+purchase\s+necessary/i,
      /(alternate\s+method\s+of\s+entry|amoe|mail-?in\s+entry|free\s+method\s+of\s+entry)/i,
    ],
    why: "A promotion with prize, chance, and consideration is an illegal lottery in every state. Removing consideration through a genuine free alternate method of entry is what makes a sweepstakes lawful.",
    fix: 'Include "NO PURCHASE NECESSARY TO ENTER OR WIN. A PURCHASE WILL NOT INCREASE YOUR CHANCES OF WINNING." and describe a free alternate method of entry with equal dignity.',
    sev: "critical",
  },
  {
    id: "COMM-225",
    name: "Odds of winning disclosure",
    cite: usc(
      "39",
      "3001",
      "Nonmailable matter — sweepstakes and skill contests (Deceptive Mail Prevention and Enforcement Act)",
    ),
    pat: [
      /odds\s+of\s+winning/i,
      /(depend\s+on\s+the\s+number\s+of\s+(eligible\s+)?entries|1\s+in\s+|approximately)/i,
    ],
    why: "Odds disclosure is required by the DMPEA for mailed promotions and by New York and Florida registration rules, and its absence is a standard UDAP theory everywhere else.",
    fix: 'State the odds — typically "Odds of winning depend on the number of eligible entries received" — or the numeric odds for an instant-win game.',
  },
  {
    id: "COMM-226",
    ver: "1.1.0",
    name: "Eligibility, age, and geographic limits",
    cite: practice("sweeps-eligibility", "eligibility and geographic limits in US promotions"),
    pat: [
      /\b(eligib|open\s+(only\s+)?to|must\s+be\s+at\s+least)/i,
      /(legal\s+residents?|18\s*\)?\s*years|void\s+where\s+prohibited|excluding)/i,
    ],
    why: "Eligibility limits are how a sponsor stays out of registration and bonding states, out of jurisdictions that ban the promotion type, and out of COPPA territory.",
    fix: "State the eligible jurisdictions and minimum age, exclude employees and immediate family, and add the void-where-prohibited limitation.",
  },
  {
    id: "COMM-227",
    name: "Start and end dates and entry period",
    cite: practice("sweeps-period", "promotion period disclosure"),
    pat: [
      /(begins?\s+(on|at)|start\s+date|promotion\s+period|entry\s+period)/i,
      /(ends?\s+(on|at)|11:59|deadline)/i,
    ],
    why: "The promotion period fixes when entries are valid and when the sponsor's obligations end. Ambiguous timing — no time zone, no end time — is the most common drafting failure in official rules.",
    fix: "State the start and end date and time with the controlling time zone, and identify the official clock for entry receipt.",
  },
  {
    id: "COMM-228",
    ver: "1.2.0",
    name: "Prize description, ARV, and winner tax responsibility",
    cite: agency(
      "IRS",
      "Form 1099-MISC reporting of prizes and awards ($2,000 or more for prizes paid after December 31, 2025)",
      "https://www.irs.gov/forms-pubs/about-form-1099-misc",
    ),
    pat: [
      /\b(approximate\s+retail\s+value|arv|prize\s+value)/i,
      /(tax(es)?\s+(are|is)\s+the\s+(sole\s+)?responsibility|1099|w-?9)/i,
    ],
    why: "For prizes paid after December 31, 2025, the Form 1099-MISC reporting threshold is $2,000 (One Big Beautiful Bill Act amending IRC § 6041(a)), indexed for inflation after 2026, and the winner owes the tax. Rules that do not disclose ARV and tax responsibility routinely produce refusals at affidavit stage.",
    fix: "Describe each prize, state its approximate retail value, state that all taxes are the winner's responsibility, and require a W-9 before award where reporting applies.",
  },
  {
    id: "COMM-229",
    name: "Sponsor identity and availability of the rules",
    cite: practice("sweeps-sponsor", "sponsor identification in official rules"),
    pat: [
      /sponsor(ed)?\s+(is|by)/i,
      /(official\s+rules\s+(are\s+)?available|for\s+a\s+copy\s+of\s+(the\s+)?(official\s+)?rules)/i,
    ],
    why: "Registration states require the sponsor's legal name and address, and entrants need a way to obtain the rules after the promotion page comes down.",
    fix: "Name the sponsor and any administrator with full legal name and address, and state where the rules and winners list remain available.",
  },
  {
    id: "COMM-230",
    ver: "1.1.0",
    name: "Winner list and publicity release",
    cite: stateLaw(
      "publicity-release",
      "state limits on conditioning a prize on a publicity release; N.Y. Civ. Rights Law §§ 50–51",
      "https://www.law.cornell.edu/wex/publicity",
    ),
    pat: [
      /(winners?\s+list|list\s+of\s+winners)/i,
      /(publicity|name,?\s+(likeness|image)|except\s+where\s+prohibited)/i,
    ],
    why: "Some states restrict conditioning a prize on a publicity release, and New York requires written consent to use a person's name or likeness commercially (N.Y. Civ. Rights Law §§ 50–51), so the standard clause carves out where prohibited. A winners-list offer is separately required in several states.",
    fix: 'Add a publicity release with an "except where prohibited by law" carve-out, and state how to request a winners list and for how long.',
  },
]);

// ── Auto-renewal ────────────────────────────────────────────────────
const AUTO_RENEWAL = pack("auto-renewal-terms", C, [
  {
    id: "COMM-231",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.2.0",
    name: "Clear and conspicuous automatic-renewal disclosure",
    cite: usc("15", "8403", "Restore Online Shoppers' Confidence Act — negative option marketing"),
    pat: [
      // "renews for a further term of one year unless you cancel" carries the
      // renewal without the adverb, and TEMP-011 already reads it that way.
      // v1.2.0 — both pillars were written in the REGULATOR'S words, and a
      // compliant consumer page is written in the SUBSCRIBER'S. The adverb
      // follows the verb in the commonest phrasing there is ("Your
      // subscription renews automatically"), which every branch here read only
      // in the reverse order; and a page that actually discloses before
      // checkout says "before you pay", not "before obtaining billing
      // information" — the statute's phrase, which a page required to be
      // understandable has a reason to avoid. A model auto-renewal page drew
      // this at CRITICAL for a disclosure that is its entire section 1.
      /(automatic(ally)?[-\s]+renew|auto-?renew|renews?\s+(?:automatically\s+)?for\s+(?:a\s+)?(?:further|additional|successive)|renew(?:s|ed|ing)?\s+automatically|continues?\s+until\s+you\s+cancel)/i,
      /(clear(ly)?\s+and\s+conspicuous|before\s+(obtaining|charging)|prior\s+to\s+(the\s+)?(charge|purchase)|before\s+you\s+(?:pay|buy|are\s+charged|subscribe)|before\s+we\s+charge|at\s+checkout|on\s+the\s+checkout\s+page|before\s+(?:collecting|we\s+collect)\s+(?:your\s+)?(?:billing|payment))/i,
    ],
    all: true,
    why: "ROSCA § 8403 makes it unlawful to charge on a negative-option basis online without clearly and conspicuously disclosing all material terms before obtaining billing information. This is the FTC's most-used consumer enforcement authority.",
    fix: "Disclose the renewal term, the renewal price, the billing frequency, and the cancellation deadline in a conspicuous block adjacent to the enrollment control, before billing information is taken.",
    sev: "critical",
  },
  {
    id: "COMM-232",
    name: "Affirmative consent to the recurring charge",
    cite: usc("15", "8403", "ROSCA — informed consent requirement"),
    pat: [
      /(you\s+(authori[sz]e|consent|agree)\s+to\s+(the\s+)?(recurring|automatic)\s+charg|by\s+(checking|clicking))/i,
      /(express(ly)?\s+(consent|authori[sz]e|agree)|affirmative\s+consent)/i,
    ],
    why: "ROSCA requires the consumer's express informed consent to the negative option feature specifically — not general assent to a terms page containing it.",
    fix: "Capture a separate affirmative act consenting to the recurring charge, and retain the record of that consent.",
    sev: "critical",
  },
  {
    id: "COMM-233",
    // 1.1.0 — an express disclaimer of this column is now reported as a
    // disclaimer rather than read as compliance (`v5/_pack.ts`, `denied`).
    // 1.2.0 — the two pillars were joined by an OR, so the bare word "cancel"
    // satisfied the whole column and the page this rule's own `why` calls the
    // paradigm violation — "To cancel, call our support line between 9am and
    // 4pm and speak to a retention specialist; cancellations by email or
    // through the website are not accepted" — passed it clean. The name states
    // a conjunction: cancellation AND simplicity. The second pillar also read
    // only the regulator's vocabulary; a page that offers the thing says "on
    // the website", "in your account", "one step", "the same means you used to
    // buy it". A phrase naming the CHANNEL ("on the website", "through the
    // website") is deliberately not here: the paradigm violation names the same
    // channel to REFUSE it — "cancellations by email or through the website are
    // not accepted" — and would have satisfied the pillar with the sentence
    // that breaks the rule.
    ver: "1.2.0",
    name: "Simple cancellation mechanism",
    cite: usc("15", "8403", "ROSCA — simple mechanisms for stopping recurring charges"),
    pat: [
      /cancel/i,
      /(online|same\s+(way|manner|medium|means|method)|one[-\s](?:click|link|step)|simple\s+mechanism|self-?service|in\s+your\s+account)/i,
    ],
    all: true,
    why: "ROSCA requires a simple mechanism to stop recurring charges, and California and several other states require cancellation in the same medium as enrollment. Phone-only cancellation of an online signup is the paradigm violation.",
    fix: "Provide online, self-service cancellation available in the same medium as enrollment, and describe it in the terms with the exact steps.",
    denied: expressDenial(String.raw`(?:online\s+)?cancellation\s+(?:mechanism|method|option)?`),
    sev: "critical",
  },
  {
    id: "COMM-234",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.2.0",
    name: "Advance renewal and price-increase notice",
    cite: stateLaw(
      "automatic-renewal",
      "advance renewal-reminder and price-change notice requirements in state automatic renewal laws",
      "https://www.law.cornell.edu/wex/consumer_protection",
    ),
    pat: [
      /(reminder|notice\s+(before|prior\s+to)\s+(the\s+)?renewal|renewal\s+notice)/i,
      new RegExp(
        String.raw`(price[-\s]+(increase|change)|amount\s+of\s+the\s+charge|${PERIOD_COUNT}\s*(?:calendar\s+)?days\s+before)`,
        "i",
      ),
    ],
    why: "California, New York, and others require a renewal reminder for longer terms and advance notice of any material price change. The notice windows differ by state and by term length.",
    fix: "Commit to a renewal reminder within the statutory window for terms that require it, and to advance notice of any price increase before it takes effect.",
  },
  {
    id: "COMM-235",
    name: "Post-cancellation confirmation",
    cite: stateLaw(
      "automatic-renewal-confirmation",
      "acknowledgment and confirmation requirements in state automatic renewal laws",
      "https://www.law.cornell.edu/wex/consumer_protection",
    ),
    pat: [
      /(confirmation|acknowledg)/i,
      /(after\s+(you\s+)?cancel|cancellation\s+(confirmation|email)|retainable\s+form)/i,
    ],
    why: "State ARLs require an acknowledgment of the auto-renewal terms in a retainable form after enrollment, and many require confirmation of cancellation. The confirmation is also the merchant's evidence in a chargeback.",
    fix: "Send a retainable post-enrollment acknowledgment of the renewal terms and cancellation method, and a confirmation when cancellation takes effect.",
  },
  {
    id: "COMM-236",
    name: "State automatic-renewal-law overlays",
    cite: stateLaw(
      "state-arl",
      "state automatic renewal statutes (California, New York, Oregon, Colorado, and others)",
      "https://www.law.cornell.edu/wex/consumer_protection",
    ),
    pat: [
      /(california|new\s+york|state\s+(law|residents))/i,
      /(automatic[-\s]+renewal\s+law|additional\s+(rights|disclosures)|if\s+you\s+(are\s+a\s+)?reside)/i,
    ],
    why: "State ARLs impose different windows, notice contents, and remedies than ROSCA, and several make an unauthorized renewal an unconditional gift to the consumer.",
    fix: "Add a state-specific supplement for the ARL states where the service is sold, or apply the strictest standard nationwide.",
  },
]);

// ── OEM / white-label ───────────────────────────────────────────────
const OEM = pack("oem-agreement", C, [
  {
    id: "COMM-237",
    ver: "1.2.0",
    name: "Embedded license scope and branding rights",
    cite: practice("oem-license", "embedded license scoping in OEM agreements"),
    pat: [
      /(embed|incorporate\s+(the\s+)?(licensed\s+)?(technology|software)\s+(in|into))/i,
      // The branding right is granted plainly: "OEM may brand the OEM Products
      // with its own marks". None of the three forms below appears in that.
      // "OEM may label the OEM Products under OEM'S OWN BRAND" — no "the"
      // before the party name, and "own" between the possessive and the
      // noun. Both forms of the possessive (a pronoun or a named party) now
      // take the optional "own".
      /(rebrand|white[- ]?label|under\s+(?:the\s+)?[A-Za-z]+['’]?s?\s+(?:own\s+)?(brand|name|label)|remove\s+(the\s+)?(supplier['’]?s?\s+)?marks|brand[^.;]{0,50}?\bwith\s+its\s+own\s+(?:marks|name|brand)|(?:its|their|(?<![A-Za-z])[A-Za-z]+['’]s)\s+own\s+(?:brand|marks|name|label))/i,
    ],
    all: true,
    why: "An OEM license is a license to make the supplier's product disappear into someone else's. Whether the OEM may remove marks, and whether the supplier may be identified at all, is the core of the deal.",
    fix: "Define the licensed technology, the permitted embedding, whether the OEM may rebrand, and what supplier attribution (if any) must remain.",
    sev: "critical",
  },
  {
    id: "COMM-238",
    name: "End-user license pass-through",
    cite: practice("oem-eula", "end-user license flow-down in OEM agreements"),
    pat: [
      /(end\s+user\s+licen[cs]e|eula|end\s+users?\s+((?:shall|will)|must)\s+(be\s+)?(bound|agree))/i,
      /(flow[- ]down|pass[- ]through|no\s+less\s+protective)/i,
    ],
    why: "The supplier has no contract with the OEM's customers. Its protections — use restrictions, disclaimers, export terms — reach them only if the OEM's EULA carries them.",
    fix: "Require the OEM's end-user terms to include stated minimum protections for the supplier, and make the OEM responsible for their enforcement.",
  },
  {
    id: "COMM-239",
    name: "Support tiering",
    cite: practice("oem-support", "level 1/2/3 support allocation in OEM agreements"),
    pat: [/(level\s+[123]|l[123]\s+support|tier\s+[123])/i, /(first-?line|second-?line|escalat)/i],
    why: "The OEM owns the customer relationship and takes first-line support; the supplier takes escalations. Without a defined split and response targets, every incident starts with a jurisdictional argument.",
    fix: "Define the L1/L2/L3 split, response and resolution targets for escalated issues, and the escalation contacts and hours.",
  },
  {
    id: "COMM-240",
    ver: "1.1.0",
    name: "IP indemnity and defense control",
    cite: practice("oem-indemnity", "IP indemnity in embedded-technology agreements"),
    pat: [/indemnif/i, /\b(infring|intellectual\s+property\s+claim)/i],
    why: "An infringement claim lands on the OEM's customer, not the supplier. The OEM needs an indemnity that reaches downstream and a defense-control allocation that does not leave it unable to settle.",
    fix: "Provide an IP indemnity covering the OEM and its end users, with defense control, a duty to procure rights or replace, and a stated cap treatment.",
  },
  {
    id: "COMM-241",
    ver: "1.1.0",
    name: "Minimum commitments and pricing",
    cite: practice("oem-pricing", "minimum commitments in OEM agreements"),
    pat: [
      /(minimum\s+(purchase|commitment|volume)|committed\s+(volume|revenue))/i,
      /\b(price|royalty|per\s+(unit|seat|copy))/i,
    ],
    why: "OEM pricing is volume-tiered and the tiers only work if the commitment is real. A commitment with no shortfall consequence is a forecast.",
    fix: "State the minimum commitment by period, the pricing tiers, and the consequence of a shortfall (true-up payment or tier reset).",
  },
  {
    id: "COMM-242",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.1.0",
    name: "Source-code escrow or continuity",
    cite: practice("oem-continuity", "business-continuity protection in embedded-technology deals"),
    pat: [
      /(escrow|continuity)/i,
      /(source[-\s]+code|bankruptcy|cease(s)?\s+(to\s+)?(do\s+business|support))/i,
    ],
    why: "An OEM whose shipping product embeds a supplier's code cannot survive that supplier's failure. Escrow with defined release conditions is the standard mitigation.",
    fix: "Add a source-code escrow with release conditions (insolvency, cessation of support, uncured material breach) and a post-release license to maintain the product.",
  },
]);

// ── Venue rental ────────────────────────────────────────────────────
const VENUE = pack("venue-rental-agreement", C, [
  {
    id: "COMM-243",
    ver: "1.2.0",
    name: "Cancellation and attrition fee schedule",
    cite: practice("venue-attrition", "attrition and cancellation damages in venue contracts"),
    pat: [
      // A cancellation SCHEDULE is written as tiered day windows, not as the
      // words "cancellation fee": "If Renter cancels MORE THAN one hundred
      // twenty (120) DAYS before the Event, Renter FORFEITS the booking
      // deposit only. Between one hundred twenty (120) and sixty (60) days,
      // Renter OWES fifty percent (50%) of the rental fee." The rule exists
      // to require exactly that, and reported it missing.
      /(cancel(l)?ation\s+(fee|schedule|charges)|liquidated\s+damages)/i,
      new RegExp(
        String.raw`cancel\w*[^.;]{0,140}?\b(?:more\s+than|within|between)\s+${PERIOD_COUNT}\s*(?:calendar\s+)?days?\b`,
        "i",
      ),
      /cancel\w*[^.;]{0,120}?\b(?:forfeits?|owes?|(?:shall|will|must)\s+pay)\b/i,
      /(attrition|room\s+block|food\s+and\s+beverage\s+minimum|sliding\s+scale)/i,
    ],
    why: "Attrition and cancellation fees are liquidated damages and are unenforceable as penalties unless they approximate the venue's actual loss and account for resale of the space.",
    fix: "State the sliding cancellation schedule and attrition formula, tie them to actual anticipated loss, and require the venue to credit resold space.",
  },
  {
    id: "COMM-244",
    ver: "1.1.0",
    name: "Force majeure and impossibility standard",
    cite: practice("venue-force-majeure", "force majeure standards in event contracts"),
    pat: [
      /force\s+majeure|(?:event|cause|circumstance)s?\s+beyond\s+(?:its|their|the\s+party['’]s|a\s+party['’]s|its\s+reasonable|their\s+reasonable)\s*(?:reasonable\s+)?control/i,
      /(impossible|impracticab|inadvisable|commercially\s+impracticable|government\s+order)/i,
    ],
    why: "The 2020 cancellations turned on whether the clause required impossibility or merely inadvisability, and whether government orders and epidemics were enumerated. Both parties need the standard stated.",
    fix: 'Enumerate the triggering events (including epidemic and government order), state the standard ("impossible, illegal, or commercially impracticable"), and set the refund and rebooking consequence.',
  },
  {
    id: "COMM-245",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.3.0",
    name: "Insurance and additional-insured status",
    cite: practice("venue-insurance", "insurance requirements in venue rental agreements"),
    pat: [
      /\binsur(e|ance)/i,
      new RegExp(
        String.raw`(additional[-\s]+insured|certificate\s+of\s+insurance|general\s+liability|(?:${CURRENCY_MARK}\d|${AMOUNT_IN_WORDS}))`,
        "i",
      ),
    ],
    why: "Venues require event liability coverage naming them as additional insured; a licensee that does not carry it is personally exposed for every guest injury.",
    fix: "State the required coverages and limits, require additional-insured status and a certificate before load-in, and add waivers of subrogation.",
  },
  {
    id: "COMM-246",
    // Also accepts the HYPHENATED spelling of the compound this rule's own
    // name hyphenates — the ordinary spelling when it is used as an
    // adjective (`v5/title-vacuity.test.ts`).
    ver: "1.2.0",
    name: "Alcohol service and dram-shop allocation",
    cite: stateLaw(
      "dram-shop",
      "dram shop and social-host liability for alcohol service",
      "https://www.law.cornell.edu/wex/dram_shop_laws",
    ),
    pat: [
      /(alcohol|liquor|bar\s+service|beverage\s+service)/i,
      /(dram[-\s]+shop|licensed\s+server|liquor\s+liability|no\s+outside\s+alcohol)/i,
    ],
    why: "Dram-shop statutes impose liability on the server, and social-host statutes can reach the host. Which party holds the license and the liquor-liability coverage decides who is exposed.",
    fix: "State who holds the liquor license, that only licensed servers may serve, and require liquor-liability coverage from the serving party.",
    when: [/\b(alcohol|liquor|bar\s+service|wine|beer|open\s+bar)/i],
  },
  {
    id: "COMM-247",
    ver: "1.1.0",
    name: "Damage deposit and restoration",
    cite: practice("venue-damage", "damage deposits and restoration obligations in venue rentals"),
    pat: [
      /(deposit|security\s+deposit)/i,
      /\b(damage|restore|return\s+the\s+(space|premises)|clean(ing|up))/i,
    ],
    why: "Restoration disputes after an event are routine. A stated deposit, a documented pre-event condition, and a return deadline convert them into a short accounting.",
    fix: "State the deposit amount, the condition standard on return, the pre- and post-event walkthrough, and the deadline for returning the unused deposit with an itemized statement.",
  },
]);

export const V5_COMMERCIAL_DIGITAL_RULES: readonly Rule[] = [
  ...WEBSITE_TOU,
  ...API_TERMS,
  ...DATA_LICENSE,
  ...LOYALTY,
  ...SWEEPSTAKES,
  ...AUTO_RENEWAL,
  ...OEM,
  ...VENUE,
];
