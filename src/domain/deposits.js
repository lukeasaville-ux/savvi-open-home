// @ts-check
// Deposit intake rule (a specification: the app does not handle deposits today, and nothing here moves money).
// A payment is recorded once. It is matched only when exactly one expected deposit fits. Anything else becomes
// ONE exception with an owner. A payment is never shown as receipted until a person receipts it.

/**
 * @typedef {{ saleId: string, purchaserId: string, amountCents: number, reference?: string }} Expected
 * @typedef {{ paymentRef: string, amountCents: number, receivedAt: string, reference?: string }} Payment
 * @typedef {{ payments: Record<string, { payment: Payment, status: "matched"|"unmatched"|"receipted", saleId?: string, purchaserId?: string, receiptedBy?: string }>,
 *             exceptions: Record<string, { id: string, paymentRef: string, reason: string, assignedTo: string, status: "open"|"resolved" }> }} DepositState
 */

/** @returns {DepositState} */
export const emptyDeposits = () => ({ payments: {}, exceptions: {} });

/**
 * @param {DepositState} state @param {Payment} payment @param {Expected[]} expected
 * @param {{ exceptionOwner: string }} opts
 * @returns {{ state: DepositState, outcome: "duplicate"|"matched"|"exception", exceptionId?: string }}
 */
export function receivePayment(state, payment, expected, opts) {
  if (!payment || !payment.paymentRef) throw new Error("a payment needs its bank reference");
  if (!Number.isSafeInteger(payment.amountCents) || payment.amountCents <= 0) throw new Error("a payment needs a positive whole number of cents");
  if (!opts || !opts.exceptionOwner) throw new Error("an owner for exceptions must be named");
  if (state.payments[payment.paymentRef]) return { state, outcome: "duplicate" };
  const taken = new Set(Object.values(state.payments).filter(p => p.saleId).map(p => p.saleId + "|" + p.purchaserId));
  const fits = (expected || []).filter(e => e.amountCents === payment.amountCents && !taken.has(e.saleId + "|" + e.purchaserId)
    && (!payment.reference || !e.reference || payment.reference.trim().toLowerCase() === e.reference.trim().toLowerCase()));
  const next = { payments: { ...state.payments }, exceptions: { ...state.exceptions } };
  if (fits.length === 1) {
    next.payments[payment.paymentRef] = { payment, status: "matched", saleId: fits[0].saleId, purchaserId: fits[0].purchaserId };
    return { state: next, outcome: "matched" };
  }
  const id = "deposit-exception:" + payment.paymentRef;
  next.payments[payment.paymentRef] = { payment, status: "unmatched" };
  next.exceptions[id] = { id, paymentRef: payment.paymentRef, reason: fits.length ? "more_than_one_possible_purchaser" : "no_matching_purchaser", assignedTo: opts.exceptionOwner, status: "open" };
  return { state: next, outcome: "exception", exceptionId: id };
}

/** Receipting is a person's act, and only on a matched payment. @param {DepositState} state @param {string} paymentRef @param {string} by */
export function receipt(state, paymentRef, by) {
  const p = state.payments[paymentRef];
  if (!p) return { ok: false, error: "unknown_payment", state };
  if (!by) return { ok: false, error: "receipt_needs_a_named_person", state };
  if (p.status === "unmatched") return { ok: false, error: "unmatched_payment_cannot_be_receipted", state };
  if (p.status === "receipted") return { ok: false, error: "already_receipted", state };
  return { ok: true, state: { ...state, payments: { ...state.payments, [paymentRef]: { ...p, status: "receipted", receiptedBy: by } } } };
}
