// @ts-check
// Two separate facts about a property that the old free-text status blurred together:
//   saleStage    where the transaction is (a legal and commercial fact)
//   publicStatus what the public is told (a publishing fact)
// Nothing in the live app uses this yet.

export const SALE_STAGES = /** @type {const} */ (["none", "under_offer", "exchanged_conditional", "exchanged_unconditional", "settled", "fallen_over"]);
export const PUBLIC_STATUSES = /** @type {const} */ (["not_listed", "off_market", "coming_soon", "available", "under_offer", "sold", "withdrawn"]);
/** @typedef {typeof SALE_STAGES[number]} SaleStage */
/** @typedef {typeof PUBLIC_STATUSES[number]} PublicStatus */

/** Which stage may follow which. A sale can fall over until it settles; a settled sale is final. @type {Record<SaleStage, SaleStage[]>} */
export const NEXT_STAGES = {
  none: ["under_offer", "exchanged_conditional", "exchanged_unconditional"],
  under_offer: ["exchanged_conditional", "exchanged_unconditional", "fallen_over", "none"],
  exchanged_conditional: ["exchanged_unconditional", "fallen_over"],
  exchanged_unconditional: ["settled", "fallen_over"],
  settled: [],
  fallen_over: ["none", "under_offer", "exchanged_conditional", "exchanged_unconditional"],
};

/** What the public may be told at each stage. @type {Record<SaleStage, PublicStatus[]>} */
export const PUBLIC_ALLOWED = {
  none: ["not_listed", "off_market", "coming_soon", "available", "withdrawn"],
  under_offer: ["not_listed", "off_market", "available", "under_offer", "withdrawn"],
  exchanged_conditional: ["not_listed", "off_market", "under_offer", "sold"],
  exchanged_unconditional: ["not_listed", "off_market", "sold"],
  settled: ["not_listed", "sold"],
  fallen_over: ["not_listed", "off_market", "coming_soon", "available", "withdrawn"],
};

/** @param {string} s @returns {s is SaleStage} */
export const isSaleStage = s => /** @type {readonly string[]} */ (SALE_STAGES).includes(s);
/** @param {string} s @returns {s is PublicStatus} */
export const isPublicStatus = s => /** @type {readonly string[]} */ (PUBLIC_STATUSES).includes(s);

/** @param {string} from @param {string} to */
export function canMoveStage(from, to) { return isSaleStage(from) && isSaleStage(to) && NEXT_STAGES[from].includes(to); }

/** A sale that has exchanged or settled. Such a property is never shown or published as available. @param {string} stage */
export const isSold = stage => stage === "exchanged_conditional" || stage === "exchanged_unconditional" || stage === "settled";

/**
 * The guard every publish path must pass. Unknown values are refused, never guessed.
 * @param {string} saleStage @param {string} publicStatus
 * @returns {{ ok: true } | { ok: false, reason: string }}
 */
export function checkPublish(saleStage, publicStatus) {
  if (!isSaleStage(saleStage)) return { ok: false, reason: "unknown sale stage: " + saleStage };
  if (!isPublicStatus(publicStatus)) return { ok: false, reason: "unknown public status: " + publicStatus };
  if (!PUBLIC_ALLOWED[saleStage].includes(publicStatus)) return { ok: false, reason: "a property at stage " + saleStage + " cannot be published as " + publicStatus };
  return { ok: true };
}

/**
 * Reads the free-text status words in use today. It only says what the words can prove: "sold" proves an exchange
 * but not whether conditions remain, so the stage comes back null and a person must confirm it.
 * @param {unknown} text
 * @returns {{ known: boolean, soldFamily: boolean, saleStage: SaleStage|null, publicStatus: PublicStatus|null }}
 */
export function fromLegacyStatus(text) {
  const t = String(text == null ? "" : text).toLowerCase().trim().replace(/[\s_-]+/g, " ");
  /** @param {boolean} soldFamily @param {SaleStage|null} saleStage @param {PublicStatus|null} publicStatus */
  const r = (soldFamily, saleStage, publicStatus) => ({ known: true, soldFamily, saleStage, publicStatus });
  switch (t) {
    case "settled": return r(true, "settled", "sold");
    case "unconditional": return r(true, "exchanged_unconditional", "sold");
    case "conditional": return r(true, "exchanged_conditional", "under_offer");
    case "sold": case "sold pending settlement": case "not settled": case "exchanged": return r(true, null, "sold");
    case "under offer": return r(false, "under_offer", "under_offer");
    case "current": case "available": case "for sale": case "active": return r(false, "none", "available");
    case "pre launch": case "coming soon": return r(false, "none", "coming_soon");
    case "off market": return r(false, "none", "off_market");
    case "withdrawn": return r(false, "none", "withdrawn");
    default: return { known: false, soldFamily: false, saleStage: null, publicStatus: null };
  }
}
