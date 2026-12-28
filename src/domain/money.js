// @ts-check
// Commission arithmetic. Deterministic, whole cents only, no floating point in any result.
// Nothing in the live app uses this yet. It is the single rule the app, the backend and the reports will share.

/** @param {unknown} n @param {string} what */
function int(n, what) {
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new Error(what + " must be a whole number that is zero or more");
  return n;
}
/** Divide whole numbers, rounding half up. @param {number} a @param {number} b */
function divRound(a, b) { return Math.floor((2 * a + b) / (2 * b)); }

/** Dollars to cents without float drift, for typed input such as "430,000" or 430000.5. @param {string|number} v */
export function centsFromDollars(v) {
  const s = String(v).replace(/[$,\s]/g, "");
  if (!/^\d+(\.\d{1,2})?$/.test(s)) throw new Error("not a dollar amount: " + v);
  const [d, c = ""] = s.split(".");
  return Number(d) * 100 + Number((c + "00").slice(0, 2));
}

/** Gross commission in cents. Rate is in basis points: 2.5% is 250. @param {number} salePriceCents @param {number} rateBps */
export function grossCommissionCents(salePriceCents, rateBps) {
  return divRound(int(salePriceCents, "sale price") * int(rateBps, "rate"), 10000);
}

export class FeeTermsNotVerified extends Error {
  /** @param {string} why */
  constructor(why) { super("Fee terms are not verified: " + why); this.name = "FeeTermsNotVerified"; }
}

/**
 * @typedef {{ kind: "percentOfGross", bps: number, gst: "included"|"added"|"none" } | { kind: "fixed", cents: number, gst: "included"|"added"|"none" }} ReferralTerm
 * @typedef {{ verifiedBy: string, verifiedAt: string, source: string, rateBps: number, gst: "included"|"added", referral?: ReferralTerm|null }} FeeTerms
 */

/**
 * The full breakdown. GST and referral figures are only ever produced from terms a named person has verified
 * against the signed authority. Unverified or incomplete terms throw: the rule never guesses.
 * @param {number} salePriceCents
 * @param {FeeTerms} terms
 */
export function commissionBreakdown(salePriceCents, terms) {
  if (!terms || typeof terms !== "object") throw new FeeTermsNotVerified("no terms given");
  if (!terms.verifiedBy || !terms.verifiedAt || !terms.source) throw new FeeTermsNotVerified("who verified them, when and from which document must all be recorded");
  if (terms.gst !== "included" && terms.gst !== "added") throw new FeeTermsNotVerified("the authority must say whether the fee includes GST or GST is added");
  const stated = grossCommissionCents(salePriceCents, terms.rateBps);
  const exGst = terms.gst === "included" ? divRound(stated * 10, 11) : stated;
  const gst = terms.gst === "included" ? stated - exGst : divRound(stated, 10);
  let referralExGst = 0, referralGst = 0;
  const r = terms.referral;
  if (r) {
    if (r.gst !== "included" && r.gst !== "added" && r.gst !== "none") throw new FeeTermsNotVerified("the referral agreement must say how GST applies");
    const base = r.kind === "percentOfGross" ? divRound(exGst * int(r.bps, "referral rate"), 10000) : r.kind === "fixed" ? int(r.cents, "referral amount") : NaN;
    if (!Number.isSafeInteger(base)) throw new FeeTermsNotVerified("unknown referral type");
    if (r.gst === "included") { referralExGst = divRound(base * 10, 11); referralGst = base - referralExGst; }
    else { referralExGst = base; referralGst = r.gst === "added" ? divRound(base, 10) : 0; }
  }
  return {
    statedCommissionCents: stated,            // the percentage applied to the price, exactly as the authority states it
    commissionExGstCents: exGst,
    gstCents: gst,
    commissionIncGstCents: exGst + gst,
    referralExGstCents: referralExGst,
    referralGstCents: referralGst,
    netExGstCents: exGst - referralExGst,     // what the agency keeps before staff splits, GST excluded
  };
}
