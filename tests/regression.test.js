// The eight rules Luke named on 28 Dec 2026. Each "describe" is one of them, in his order.
// These prove the shared rule set in src/domain. Where the live system does not yet use a rule, the report says so.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { signingState, contractStage, isExchanged, exchangedAt, waitingOn } from "../src/domain/contractState.js";
import { createLedger, eventKey } from "../src/domain/events.js";
import { emptyDeposits, receivePayment, receipt } from "../src/domain/deposits.js";
import { centsFromDollars, grossCommissionCents, commissionBreakdown, FeeTermsNotVerified } from "../src/domain/money.js";
import { SALE_STAGES, PUBLIC_STATUSES, PUBLIC_ALLOWED, canMoveStage, checkPublish, isSold, fromLegacyStatus } from "../src/domain/listingStatus.js";
import { applyUpdate, addNote } from "../src/domain/concurrency.js";
import { can, ACTION_PERMISSION, PERMISSIONS, ROLES } from "../src/domain/permissions.js";

const T = "2027-01-15T10:00:00+11:00";
const parties = (...signed) => [
  { id: "vendor-1", role: "vendor", signedAt: signed[0] ? T : null }, { id: "vendor-2", role: "vendor", signedAt: signed[1] ? T : null },
  { id: "buyer-1", role: "purchaser", signedAt: signed[2] ? T : null }, { id: "witness", role: "witness", required: false, signedAt: null }];

describe("1. a multi-party contract is exchanged only when every required party has signed", () => {
  it("is not exchanged while any required party is outstanding", () => {
    expect(signingState(parties(0, 0, 0))).toBe("unsigned");
    expect(signingState(parties(1, 0, 0))).toBe("partly_signed");
    expect(signingState(parties(1, 1, 0))).toBe("partly_signed");
    expect(waitingOn(parties(1, 1, 0))).toEqual(["buyer-1"]);
    for (const p of [parties(0, 0, 0), parties(1, 0, 0), parties(1, 1, 0), parties(0, 0, 1), parties(1, 0, 1)]) {
      expect(contractStage({ parties: p })).toBe("out_for_signing");
      expect(isExchanged(p)).toBe(false);
      expect(exchangedAt(p)).toBe(null);
    }
  });
  it("both vendors signing is not enough: the purchaser must sign too", () => {
    expect(isExchanged(parties(1, 1, 0))).toBe(false);
  });
  it("is exchanged once every required party has signed; an optional party does not hold it up", () => {
    expect(signingState(parties(1, 1, 1))).toBe("fully_signed");
    expect(isExchanged(parties(1, 1, 1))).toBe(true);
    expect(contractStage({ parties: parties(1, 1, 1) })).toBe("exchanged");
    expect(waitingOn(parties(1, 1, 1))).toEqual([]);
  });
  it("the exchange moment is the last signature, whatever order they signed in", () => {
    const p = [{ id: "buyer-1", role: "purchaser", signedAt: "2027-01-16T18:05:00+11:00" }, { id: "vendor-1", role: "vendor", signedAt: "2027-01-15T09:00:00+11:00" },
      { id: "vendor-2", role: "vendor", signedAt: "2027-01-17T08:30:00+11:00" }];
    expect(exchangedAt(p)).toBe("2027-01-17T08:30:00+11:00");
    expect(exchangedAt(parties(1, 1, 1))).toBe(T);
  });
  it("a contract with nobody on it is a draft, never exchanged", () => {
    expect(contractStage({ parties: [] })).toBe("draft");
    expect(isExchanged([])).toBe(false);
    expect(isExchanged([{ id: "witness", role: "witness", required: false, signedAt: T }])).toBe(false);
  });
});

describe("2. duplicate or delayed events never duplicate documents, payments, messages or tasks", () => {
  const key = eventKey({ source: "esign", kind: "submission.completed", id: 4242 });
  const slow = sent => async () => { await new Promise(r => setTimeout(r, 15)); sent.push("executed contract emailed"); return "sent"; };
  it("two deliveries at the same instant send once", async () => {
    const sent = [], ledger = createLedger(new Map());
    const out = await Promise.all([ledger.processOnce(key, slow(sent)), ledger.processOnce(key, slow(sent))]);
    expect(sent).toHaveLength(1);
    expect(out.map(o => o.ran).sort()).toEqual([false, true]);
    expect(out.find(o => !o.ran).reason).toBe("in_progress");
  });
  it("ten late repeats send nothing more", async () => {
    const sent = [], ledger = createLedger(new Map());
    await ledger.processOnce(key, slow(sent));
    for (let i = 0; i < 10; i++) expect(await ledger.processOnce(key, slow(sent))).toMatchObject({ ran: false, reason: "already_done" });
    expect(sent).toHaveLength(1);
  });
  it("a failed send is reported and can be retried, and the retry sends once", async () => {
    const sent = [], ledger = createLedger(new Map());
    await expect(ledger.processOnce(key, async () => { throw new Error("mail service down"); })).rejects.toThrow("mail service down");
    expect(ledger.state(key)).toBe("none");
    await ledger.processOnce(key, slow(sent)); await ledger.processOnce(key, slow(sent));
    expect(sent).toHaveLength(1);
  });
  it("a claim left behind by a crash is taken over after the wait, not before", async () => {
    let t = 0; const sent = [], store = new Map(), ledger = createLedger(store, { now: () => t, staleClaimMs: 600000 });
    ledger.claim(key);
    t = 599999; expect(await ledger.processOnce(key, slow(sent))).toMatchObject({ ran: false, reason: "in_progress" });
    t = 600001; expect(await ledger.processOnce(key, slow(sent))).toMatchObject({ ran: true });
    expect(sent).toHaveLength(1);
  });
  it("different events are never confused, and an event without an id is refused", () => {
    expect(eventKey({ source: "esign", kind: "submission.completed", id: 1 })).not.toBe(eventKey({ source: "esign", kind: "form.completed", id: 1 }));
    expect(() => eventKey({ source: "esign", kind: "x", id: "" })).toThrow();
  });
});

describe("3. a deposit received but unmatched creates one assigned exception and is never marked receipted", () => {
  const expected = [{ saleId: "sale-1", purchaserId: "buyer-1", amountCents: 4300000 }, { saleId: "sale-2", purchaserId: "buyer-2", amountCents: 5000000 }];
  const pay = (ref, cents) => ({ paymentRef: ref, amountCents: cents, receivedAt: T });
  const owner = { exceptionOwner: "operations" };
  it("an unmatched payment becomes exactly one open exception with an owner", () => {
    const a = receivePayment(emptyDeposits(), pay("BANK-001", 1234500), expected, owner);
    expect(a.outcome).toBe("exception");
    expect(Object.values(a.state.exceptions)).toEqual([{ id: "deposit-exception:BANK-001", paymentRef: "BANK-001", reason: "no_matching_purchaser", assignedTo: "operations", status: "open" }]);
    expect(a.state.payments["BANK-001"].status).toBe("unmatched");
  });
  it("the same bank line arriving again creates nothing new", () => {
    let s = receivePayment(emptyDeposits(), pay("BANK-001", 1234500), expected, owner).state;
    for (let i = 0; i < 5; i++) { const r = receivePayment(s, pay("BANK-001", 1234500), expected, owner); expect(r.outcome).toBe("duplicate"); s = r.state; }
    expect(Object.keys(s.exceptions)).toHaveLength(1);
    expect(Object.keys(s.payments)).toHaveLength(1);
  });
  it("an unmatched payment cannot be receipted", () => {
    const s = receivePayment(emptyDeposits(), pay("BANK-001", 1234500), expected, owner).state;
    expect(receipt(s, "BANK-001", "Madeline")).toMatchObject({ ok: false, error: "unmatched_payment_cannot_be_receipted" });
  });
  it("two possible purchasers is an exception, not a guess", () => {
    const twins = [{ saleId: "sale-1", purchaserId: "buyer-1", amountCents: 4300000 }, { saleId: "sale-3", purchaserId: "buyer-3", amountCents: 4300000 }];
    expect(receivePayment(emptyDeposits(), pay("BANK-002", 4300000), twins, owner)).toMatchObject({ outcome: "exception" });
  });
  it("a clean match is matched, and still not receipted until a named person receipts it", () => {
    const m = receivePayment(emptyDeposits(), pay("BANK-003", 4300000), expected, owner);
    expect(m.outcome).toBe("matched");
    expect(m.state.payments["BANK-003"]).toMatchObject({ status: "matched", saleId: "sale-1", purchaserId: "buyer-1" });
    expect(receipt(m.state, "BANK-003", "").ok).toBe(false);
    expect(receipt(m.state, "BANK-003", "Madeline").state.payments["BANK-003"]).toMatchObject({ status: "receipted", receiptedBy: "Madeline" });
  });
  it("an exception owner must be named", () => { expect(() => receivePayment(emptyDeposits(), pay("BANK-004", 100), expected, {})).toThrow(); });
});

describe("4. $430,000 at 2.5% is $10,750 before deductions; GST and referrals only against verified terms", () => {
  const price = centsFromDollars("430,000");
  const verified = { verifiedBy: "Luke", verifiedAt: T, source: "signed authority", rateBps: 250 };
  it("gross commission is exactly $10,750.00", () => {
    expect(price).toBe(43000000);
    expect(grossCommissionCents(price, 250)).toBe(1075000);
  });
  it("has no floating point drift on awkward figures", () => {
    expect(grossCommissionCents(centsFromDollars("1,234,567.89"), 275)).toBe(3395062);   // 33,950.6169... rounds to .62
    expect(grossCommissionCents(centsFromDollars("0.01"), 250)).toBe(0);
    expect(centsFromDollars(430000.5)).toBe(43000050);
    expect(() => centsFromDollars("430k")).toThrow();
    expect(() => grossCommissionCents(43000000.5, 250)).toThrow();
  });
  it("refuses to produce GST or referral figures from unverified terms", () => {
    expect(() => commissionBreakdown(price, { rateBps: 250, gst: "included" })).toThrow(FeeTermsNotVerified);
    expect(() => commissionBreakdown(price, { ...verified })).toThrow(FeeTermsNotVerified);                       // GST treatment not stated
    expect(() => commissionBreakdown(price, { ...verified, gst: "included", referral: { kind: "percentOfGross", bps: 2000 } })).toThrow(FeeTermsNotVerified);
    expect(() => commissionBreakdown(price, null)).toThrow(FeeTermsNotVerified);
  });
  it("fee stated as including GST: $10,750.00 holds $977.27 of GST", () => {
    expect(commissionBreakdown(price, { ...verified, gst: "included" })).toMatchObject({ statedCommissionCents: 1075000, commissionExGstCents: 977273, gstCents: 97727, commissionIncGstCents: 1075000, netExGstCents: 977273 });
  });
  it("fee stated as plus GST: $10,750.00 plus $1,075.00", () => {
    expect(commissionBreakdown(price, { ...verified, gst: "added" })).toMatchObject({ commissionExGstCents: 1075000, gstCents: 107500, commissionIncGstCents: 1182500 });
  });
  it("a verified 20% referral plus GST comes off the ex-GST commission", () => {
    const b = commissionBreakdown(price, { ...verified, gst: "added", referral: { kind: "percentOfGross", bps: 2000, gst: "added" } });
    expect(b).toMatchObject({ referralExGstCents: 215000, referralGstCents: 21500, netExGstCents: 860000 });
  });
  it("the parts always add up to the whole, to the cent", () => {
    for (const p of [43000000, 99999999, 12345678, 100, 1]) for (const bps of [150, 200, 250, 275, 330]) for (const gst of ["included", "added"]) {
      const b = commissionBreakdown(p, { ...verified, rateBps: bps, gst, referral: { kind: "percentOfGross", bps: 2500, gst: "included" } });
      expect(b.commissionExGstCents + b.gstCents).toBe(b.commissionIncGstCents);
      expect(b.netExGstCents + b.referralExGstCents).toBe(b.commissionExGstCents);
      for (const v of Object.values(b)) expect(Number.isSafeInteger(v)).toBe(true);
    }
  });
});

describe("5. conditional, unconditional, settled and public listing statuses stay distinct", () => {
  it("the sale stages are separate values, and so are the public ones", () => {
    expect(new Set(SALE_STAGES).size).toBe(SALE_STAGES.length);
    for (const s of ["exchanged_conditional", "exchanged_unconditional", "settled"]) expect(SALE_STAGES).toContain(s);
    expect(SALE_STAGES.filter(s => PUBLIC_STATUSES.includes(s))).toEqual(["under_offer"]);   // one shared word, held in two separate fields
  });
  it("a sale moves forward one step at a time and a settled sale is final", () => {
    expect(canMoveStage("exchanged_conditional", "exchanged_unconditional")).toBe(true);
    expect(canMoveStage("exchanged_conditional", "settled")).toBe(false);
    expect(canMoveStage("exchanged_unconditional", "settled")).toBe(true);
    expect(canMoveStage("settled", "none")).toBe(false);
    expect(canMoveStage("exchanged_conditional", "fallen_over")).toBe(true);
    expect(canMoveStage("settled", "made_up")).toBe(false);
  });
  it("the words used today are read only for what they prove", () => {
    expect(fromLegacyStatus("Settled")).toMatchObject({ saleStage: "settled", soldFamily: true });
    expect(fromLegacyStatus("Sold pending settlement")).toMatchObject({ known: true, soldFamily: true, saleStage: null });   // sold, but conditions unknown
    expect(fromLegacyStatus("not_settled")).toMatchObject({ soldFamily: true, saleStage: null });
    expect(fromLegacyStatus("Under offer")).toMatchObject({ soldFamily: false, saleStage: "under_offer" });
    expect(fromLegacyStatus("conditional").saleStage).not.toBe(fromLegacyStatus("unconditional").saleStage);
    expect(fromLegacyStatus("something new")).toEqual({ known: false, soldFamily: false, saleStage: null, publicStatus: null });
  });
});

describe("6. a sold listing cannot be published as available", () => {
  it("no exchanged or settled stage allows available or coming soon", () => {
    for (const s of SALE_STAGES.filter(isSold)) {
      expect(PUBLIC_ALLOWED[s]).not.toContain("available");
      expect(PUBLIC_ALLOWED[s]).not.toContain("coming_soon");
      expect(checkPublish(s, "available")).toMatchObject({ ok: false });
    }
    expect(SALE_STAGES.filter(isSold)).toEqual(["exchanged_conditional", "exchanged_unconditional", "settled"]);
  });
  it("unknown values are refused rather than guessed", () => {
    expect(checkPublish("sold-ish", "available").ok).toBe(false);
    expect(checkPublish("none", "live").ok).toBe(false);
    expect(checkPublish(undefined, "available").ok).toBe(false);
  });
  it("an ordinary listing can still be published, and a sale that falls over can come back", () => {
    expect(checkPublish("none", "available")).toEqual({ ok: true });
    expect(checkPublish("fallen_over", "available")).toEqual({ ok: true });
    expect(checkPublish("settled", "sold")).toEqual({ ok: true });
  });
});

describe("7. changes cannot silently erase records or overwrite newer updates", () => {
  const rec = { id: "contact-1", version: 3, firstName: "Alex", mobile: "+61400000001", notes: "prefers a call" };
  const meta = { baseVersion: 3, by: "Sam", at: T };
  it("a save based on an older copy is refused and nothing changes", () => {
    const first = applyUpdate(rec, { mobile: "+61400000002" }, meta);
    expect(first.ok).toBe(true); expect(first.record.version).toBe(4);
    const late = applyUpdate(first.record, { firstName: "Alexander" }, { ...meta, by: "Luke" });   // still thinks it is on version 3
    expect(late).toMatchObject({ ok: false, error: "stale", currentVersion: 4 });
    expect(first.record.mobile).toBe("+61400000002");
  });
  it("a filled field cannot be blanked unless the clear is asked for by name", () => {
    expect(applyUpdate(rec, { mobile: "", notes: null }, meta)).toMatchObject({ ok: false, error: "would_erase", fields: ["mobile", "notes"] });
    const ok = applyUpdate(rec, { notes: "" }, { ...meta, clear: ["notes"] });
    expect(ok.ok).toBe(true); expect(ok.record.notes).toBe("");
  });
  it("every change leaves a record of who, when, and the before and after", () => {
    const r = applyUpdate(rec, { firstName: "Alexander" }, meta);
    expect(r.audit).toEqual({ recordId: "contact-1", by: "Sam", at: T, fromVersion: 3, toVersion: 4, changed: { firstName: { before: "Alex", after: "Alexander" } } });
    expect(applyUpdate(rec, { firstName: "Alex" }, meta)).toMatchObject({ ok: true, audit: null });
    expect(applyUpdate(rec, { firstName: "X" }, { baseVersion: 3 }).ok).toBe(false);
    expect(rec).toEqual({ id: "contact-1", version: 3, firstName: "Alex", mobile: "+61400000001", notes: "prefers a call" });   // the input is never mutated
  });
  it("two people adding notes at once both keep their note, and a repeat adds nothing", () => {
    const a = { id: "n-a", text: "called", by: "Sam", at: T }, b = { id: "n-b", text: "texted", by: "Luke", at: T };
    const both = addNote(addNote([], a), b);
    expect(both.map(n => n.id)).toEqual(["n-a", "n-b"]);
    expect(addNote(both, a)).toHaveLength(2);
  });
});

describe("8. no restricted financial or personal data without the right permission", () => {
  const director = { id: "u-dir", role: "director" }, agent = { id: "u-agt", role: "agent" }, ops = { id: "u-ops", role: "operations" };
  it("nobody who is signed out reaches anything but the public actions", () => {
    for (const [action, need] of Object.entries(ACTION_PERMISSION)) expect(can(null, action).allowed, action).toBe(need === "public");
  });
  it("commission figures: the director sees all, an agent only their own, operations none", () => {
    expect(can(director, "getGci", { ownerId: "u-agt" }).allowed).toBe(true);
    expect(can(agent, "getGci", { ownerId: "u-agt" }).allowed).toBe(true);
    expect(can(agent, "getGci", { ownerId: "u-dir" })).toEqual({ allowed: false, reason: "not_the_owner" });
    expect(can(agent, "getGci").allowed).toBe(false);
    expect(can(ops, "getGci", { ownerId: "u-ops" }).allowed).toBe(false);
  });
  it("mail is only ever a person's own, the director included", () => {
    expect(can(director, "listMail", { ownerId: "u-agt" }).allowed).toBe(false);
    expect(can(director, "getMail", { ownerId: "u-dir" }).allowed).toBe(true);
    expect(can(agent, "getMail", { ownerId: "u-dir" }).allowed).toBe(false);
  });
  it("deleting is the director's alone", () => {
    expect(can(director, "deleteInspection").allowed).toBe(true);
    expect(can(agent, "deleteInspection").allowed).toBe(false);
    expect(can(ops, "deleteInspection").allowed).toBe(false);
  });
  it("anything unknown is refused: action, role or user", () => {
    expect(can(director, "exportEverything")).toEqual({ allowed: false, reason: "unknown_action" });
    expect(can({ id: "u-x", role: "intern" }, "getListings")).toEqual({ allowed: false, reason: "unknown_role" });
    expect(can({ role: "director" }, "getListings").allowed).toBe(false);
    expect(can(director, "toString").allowed).toBe(false);
  });
  it("every permission names every role, and every action the app calls has a permission", () => {
    for (const [name, grants] of Object.entries(PERMISSIONS)) expect(Object.keys(grants).sort(), name).toEqual([...ROLES].sort());
    const app = readFileSync(new URL("../src/App.jsx", import.meta.url), "utf8");
    const called = [...new Set([...app.matchAll(/\bcall\("([A-Za-z0-9_]+)"/g)].map(m => m[1]))];
    expect(called.length).toBeGreaterThan(40);
    expect(called.filter(a => !Object.prototype.hasOwnProperty.call(ACTION_PERMISSION, a))).toEqual([]);
  });
});
