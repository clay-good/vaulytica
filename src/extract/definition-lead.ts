/**
 * The words a drafter may put between a defining parenthetical's "(" and the
 * quoted term, besides an article: `(hereinafter "Seller")`, `(hereafter the
 * "Buyer")`, `(referred to herein as the "Company")`, `(hereinafter called
 * "Lessee")`, `(also known as "Acme")`.
 *
 * ONE list, used by every recognizer that reads a defining parenthetical. Each
 * of them once carried its own copy, and the copies disagreed: the definitions
 * extractor knew "hereinafter" while the party-role patterns knew only "the",
 * so `(hereinafter "Seller")` defined the term and lost the role, and the
 * asymmetry checks went blind on 31 specimens. "hereafter" and "referred to
 * herein as" were missing from every copy and moved 49 and 86 specimens.
 *
 * An alternation of single words, meant to be repeated by the consumer —
 * "referred to herein as" is three of them — and written in both cases for
 * the consumers that are case-sensitive.
 */
export const DEFINITION_LEAD_WORD = String.raw`hereinafter|hereafter|herein|sometimes|also|referred\s+to|called|known|designated|as|HEREINAFTER|HEREAFTER|HEREIN|SOMETIMES|ALSO|REFERRED\s+TO|CALLED|KNOWN|DESIGNATED|AS`;
