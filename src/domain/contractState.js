// @ts-check
// Signing and exchange are two different facts. Signing is what the e-sign service reports.
// Exchange is confirmed and recorded by a person. Nothing in the live app uses this yet.

/** @typedef {{ id: string, role: string, required?: boolean, signedAt?: string|null }} Party */

/** @param {Party[]} parties @returns {"no_parties"|"unsigned"|"partly_signed"|"fully_signed"} */
export function signingState(parties) {
  const req = (parties || []).filter(p => p && p.required !== false);
  if (!req.length) return "no_parties";
  const n = req.filter(p => !!p.signedAt).length;
  return n === 0 ? "unsigned" : n < req.length ? "partly_signed" : "fully_signed";
}

/** Who still has to sign. @param {Party[]} parties */
export const waitingOn = parties => (parties || []).filter(p => p && p.required !== false && !p.signedAt).map(p => p.id);

/**
 * @typedef {{ confirmedBy: string, confirmedAt: string, contractDate: string }} Exchange
 * @param {{ parties: Party[], exchange?: Exchange|null }} c
 * @returns {"draft"|"out_for_signing"|"fully_signed"|"exchanged"}
 */
export function contractStage(c) {
  const s = signingState(c.parties);
  if (s === "no_parties" || s === "unsigned") return s === "unsigned" ? "out_for_signing" : "draft";
  if (s === "partly_signed") return "out_for_signing";
  return c.exchange && c.exchange.confirmedBy && c.exchange.confirmedAt && c.exchange.contractDate ? "exchanged" : "fully_signed";
}

/**
 * Recording an exchange. Refused unless every required party has signed and a named person confirms it.
 * @param {{ parties: Party[], exchange?: Exchange|null }} c @param {Partial<Exchange>} x
 */
export function recordExchange(c, x) {
  if (signingState(c.parties) !== "fully_signed") return { ok: false, error: "not_fully_signed", waitingOn: waitingOn(c.parties) };
  if (!x || !x.confirmedBy || !x.confirmedAt || !x.contractDate) return { ok: false, error: "exchange_needs_who_when_and_contract_date" };
  if (c.exchange) return { ok: false, error: "already_exchanged" };
  return { ok: true, contract: { ...c, exchange: { confirmedBy: x.confirmedBy, confirmedAt: x.confirmedAt, contractDate: x.contractDate } } };
}
