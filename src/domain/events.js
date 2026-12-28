// @ts-check
// Doing a thing exactly once when the message asking for it can arrive twice, late or out of order.
// The pattern: CLAIM the event before any slow work, do the work, then mark it done. A second delivery finds the
// claim and stops. A failure releases the claim so a later retry can run. Nothing in the live app uses this yet.

/** The identity of an inbound event: same source, kind and id means the same event. @param {{ source: string, kind: string, id: string|number }} e */
export function eventKey(e) {
  if (!e || !e.source || !e.kind || e.id === undefined || e.id === null || e.id === "") throw new Error("an event needs a source, a kind and an id");
  return [e.source, e.kind, String(e.id)].join(":");
}

/**
 * A ledger over any store with a synchronous get/set/delete (a Map here, one locked table or file in production).
 * @param {{ get(k: string): any, set(k: string, v: any): any, delete(k: string): any }} store
 * @param {{ now?: () => number, staleClaimMs?: number }} [opts]
 */
export function createLedger(store, opts = {}) {
  const now = opts.now || (() => Date.now());
  const staleMs = opts.staleClaimMs || 10 * 60 * 1000;
  /** Take the event if nobody has it. Synchronous on purpose: there is no gap between the check and the claim. @param {string} key */
  function claim(key) {
    const cur = store.get(key);
    if (cur && cur.state === "done") return { claimed: false, reason: "already_done" };
    if (cur && cur.state === "claimed" && now() - cur.at < staleMs) return { claimed: false, reason: "in_progress" };
    store.set(key, { state: "claimed", at: now(), attempts: ((cur && cur.attempts) || 0) + 1 });
    return { claimed: true, reason: cur ? "retry_after_stale_claim" : "new" };
  }
  /**
   * Run the effect once for this event.
   * @template T @param {string} key @param {() => Promise<T>|T} effect
   * @returns {Promise<{ ran: boolean, reason: string, result?: T }>}
   */
  async function processOnce(key, effect) {
    const c = claim(key);
    if (!c.claimed) return { ran: false, reason: c.reason };
    const mine = store.get(key);
    try {
      const result = await effect();
      store.set(key, { state: "done", at: now(), attempts: mine.attempts });
      return { ran: true, reason: c.reason, result };
    } catch (e) {
      store.delete(key);            // release, so a retry is possible; the failure is reported, never swallowed
      throw e;
    }
  }
  return { claim, processOnce, state: (/** @type {string} */ key) => (store.get(key) || {}).state || "none" };
}
