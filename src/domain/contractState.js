// @ts-check
// Savvi's rule (Luke, 28 Dec 2026): a contract is exchanged once every required party has signed it.
// Until then it is out for signing, however many have signed. The exchange moment is the last signature.

/** @typedef {{ id: string, role: string, required?: boolean, signedAt?: string|null }} Party */

/** @param {Party[]} parties */
const required = parties => (parties || []).filter(p => p && p.required !== false);

/** @param {Party[]} parties @returns {"no_parties"|"unsigned"|"partly_signed"|"fully_signed"} */
export function signingState(parties) {
  const req = required(parties);
  if (!req.length) return "no_parties";
  const n = req.filter(p => !!p.signedAt).length;
  return n === 0 ? "unsigned" : n < req.length ? "partly_signed" : "fully_signed";
}

/** Who still has to sign. @param {Party[]} parties */
export const waitingOn = parties => required(parties).filter(p => !p.signedAt).map(p => p.id);

/** True only when every required party has signed. @param {Party[]} parties */
export const isExchanged = parties => signingState(parties) === "fully_signed";

/**
 * When the contract became exchanged: the moment the last required party signed. Null until all have.
 * @param {Party[]} parties @returns {string|null}
 */
export function exchangedAt(parties) {
  if (!isExchanged(parties)) return null;
  let last = "", lastMs = -Infinity;
  for (const p of required(parties)) {
    const ms = Date.parse(String(p.signedAt));
    if (Number.isNaN(ms)) return null;
    if (ms > lastMs) { lastMs = ms; last = String(p.signedAt); }
  }
  return last || null;
}

/**
 * @param {{ parties: Party[] }} c
 * @returns {"draft"|"out_for_signing"|"exchanged"}
 */
export function contractStage(c) {
  const s = signingState(c.parties);
  if (s === "no_parties") return "draft";
  return s === "fully_signed" ? "exchanged" : "out_for_signing";
}
