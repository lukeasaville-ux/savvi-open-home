// Inputs for the slice 1 baseline. Synthetic values only: no real people, numbers or addresses.
const D = (y, m, d) => ({ $date: [y, m, d] }); // a local calendar date, rebuilt by the runner
export const CASES = {
  toE164AU: [[""], [null], [undefined], ["0400 000 001"], ["0400000001"], ["+61400000001"], ["61400000001"], ["400000001"],
    ["+61 (0)400 000 001"], ["0011 44 20 7946 0000"], ["(03) 9000 0000"], ["03 9000 0000"], ["+44 20 7946 0000"], ["12345"], ["abc"], [" 0400-000-001 "], [400000001]],
  smsNumberOk: [[""], ["0400 000 001"], ["+61400000001"], ["400000001"], ["03 9000 0000"], ["+61390000000"], ["0400 000 00"], ["04000000011"],
    ["+44 20 7946 0000"], ["+1 202 555 0100"], ["12345"], ["abc"], [null]],
  emailOk: [[""], [null], ["a@b.co"], [" a@b.co "], ["a@b"], ["a b@c.com"], ["a@b.c"], ["first.last+tag@example.com.au"], ["@example.com"], ["a@@b.com"], ["a@b.com."]],
  phoneKey: [[""], [null], ["0400 000 001"], ["+61 400 000 001"], ["400000001"], ["61400000001"], ["03 9000 0000"], ["0061400000001"], ["abc"]],
  isDeadListing: [[""], [null], ["Sold"], ["settled"], ["Sold pending settlement"], ["Withdrawn"], ["off-market"], ["Off Market"], ["Leased"], ["rented"],
    ["Under offer"], ["current"], ["Pre-launch"], ["unconditional"], ["conditional"], [" sold "], ["SOLD"]],
  isSoldish: [[null], [{}], [{ statusText: "Sold" }], [{ statusText: "settled" }], [{ statusText: "Sold pending settlement" }], [{ statusText: "Under offer" }],
    [{ statusText: "current" }], [{ statusText: "off-market" }], [{ statusText: "withdrawn" }], [{ statusText: " SOLD " }], [{ statusText: "pre-launch" }]],
  isExchanged: [[null], [{}], [{ statusText: "Sold" }], [{ statusText: "settled" }], [{ statusText: "Sold pending settlement" }], [{ statusText: "Under offer" }],
    [{ statusText: "current" }], [{ statusText: "off-market" }], [{ statusText: "withdrawn" }]],
  _iso: [[D(2026, 12, 28)], [D(2027, 1, 1)], [D(2027, 3, 8)], [D(2028, 2, 29)]],
  _isVicHol: [[D(2026, 12, 25)], [D(2026, 12, 28)], [D(2026, 12, 29)], [D(2027, 1, 1)], [D(2027, 1, 26)], [D(2027, 4, 25)], [D(2027, 4, 26)], [D(2027, 12, 25)]],
  adjustBizDay: [[D(2027, 2, 6)], [D(2027, 2, 7)], [D(2027, 2, 8)], [D(2026, 12, 25)], [D(2026, 12, 26)], [D(2026, 12, 27)], [D(2027, 1, 1)], [D(2027, 1, 26)],
    [D(2027, 3, 26)], [D(2027, 3, 27)], [D(2027, 3, 28)], [D(2027, 12, 25)], [D(2027, 12, 26)]],
  dateFromDays: [["30", D(2026, 12, 1)], ["60 days", D(2026, 12, 1)], [45, D(2026, 12, 1)], ["90", D(2026, 10, 1)], ["", D(2026, 12, 1)], ["abc", D(2026, 12, 1)],
    ["0", D(2026, 12, 1)], ["30", D(2026, 11, 25)], ["14", D(2026, 12, 11)], ["120", D(2026, 12, 1)], ["30/60", D(2026, 12, 1)], ["7", D(2027, 3, 19)]],
  computeSettleDate: [["60 days", D(2026, 12, 1)], ["30 Days", D(2026, 12, 1)], ["1 day", D(2026, 12, 1)], ["Fri 5 March 2027", D(2026, 12, 1)], ["", D(2026, 12, 1)],
    [null, D(2026, 12, 1)], ["on signing", D(2026, 12, 1)], ["30-60 days", D(2026, 12, 1)]],
  fmtContractDate: [[null], [D(2026, 12, 10)], [D(2027, 1, 1)], [D(2027, 6, 30)]],
  isoFromLoose: [[""], [null], ["on signing"], ["day of sale"], ["within 7 days"], ["2026-12-10"], ["not a date"], ["on settlement"], ["possession"]],
  niceFromIso: [[""], [null], ["2026-12-10"], ["2027-01-01"], ["nonsense"]],
};
export function revive(v) {
  if (v && typeof v === "object" && Array.isArray(v.$date)) return new Date(v.$date[0], v.$date[1] - 1, v.$date[2]);
  return v;
}
// Results are stored in a form that does not depend on the machine: a Date becomes its local calendar day.
export function freeze(v) {
  if (v instanceof Date) return { $day: v.getFullYear() + "-" + String(v.getMonth() + 1).padStart(2, "0") + "-" + String(v.getDate()).padStart(2, "0") };
  return v === undefined ? { $undefined: true } : v;
}
