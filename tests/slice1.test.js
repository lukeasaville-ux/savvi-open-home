// Slice 1 baseline: the helpers moved out of App.jsx must behave exactly as they did in the pinned release.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import golden from "./golden/slice1.json";
import { CASES, revive, freeze } from "./tools/slice1-cases.mjs";
import { declText, NAMES } from "./tools/capture-golden.mjs";
import * as contact from "../src/lib/contact.js";
import * as listingStatus from "../src/lib/listingStatus.js";
import * as settlementDates from "../src/lib/settlementDates.js";

const api = { ...contact, ...listingStatus, ...settlementDates };
const FILES = ["contact", "listingStatus", "settlementDates"];
const moved = FILES.flatMap(f => readFileSync(new URL("../src/lib/" + f + ".js", import.meta.url), "utf8").split("\n").map(l => l.replace(/^export /, "")));

describe("slice 1: moved word for word", () => {
  for (const name of NAMES) {
    it(name + " has the same source text as the pinned release", () => {
      expect(declText(moved, name)).toBe(golden.source[name]);
    });
  }
  it("App.jsx no longer declares any of them", () => {
    const app = readFileSync(new URL("../src/App.jsx", import.meta.url), "utf8").split("\n");
    for (const name of NAMES) expect(app.some(l => new RegExp("^(?:const|function)\\s+" + name.replace(/[$]/g, "\\$") + "\\b").test(l))).toBe(false);
  });
});

describe("slice 1: same answers as the pinned release", () => {
  it("runs in Melbourne time, like the app", () => { expect(process.env.TZ).toBe("Australia/Melbourne"); });
  for (const [fn, rows] of Object.entries(CASES)) {
    it(fn + " (" + rows.length + " cases)", () => {
      rows.forEach((args, i) => {
        const want = golden.results[fn][i];
        let got;
        try { got = { result: freeze(api[fn](...args.map(revive))) }; } catch (e) { got = { threw: String(e && e.message) }; }
        expect(JSON.parse(JSON.stringify(got)), fn + " case " + i).toEqual(JSON.parse(JSON.stringify(want.threw !== undefined ? { threw: want.threw } : { result: want.result })));
      });
    });
  }
  it("the status lists and the holiday list are unchanged", () => {
    expect(listingStatus.SV_NOT_ACTIVE).toEqual(golden.constants.SV_NOT_ACTIVE);
    expect(listingStatus.SOLDISH).toEqual(golden.constants.SOLDISH);
    expect(settlementDates.VIC_HOLS).toEqual(golden.constants.VIC_HOLS);
  });
});

// Behaviour the baseline exposed. These tests record what the code does TODAY so a later fix is a visible, reviewed change.
describe("slice 1: known oddities, recorded not fixed", () => {
  it("a mobile written +61 (0)4xx keeps its extra zero and is then refused for texting", () => {
    expect(contact.toE164AU("+61 (0)400 000 001")).toBe("+610400000001");
    expect(contact.smsNumberOk("+61 (0)400 000 001")).toBe(false);
  });
  it("days typed as 30/60 are read as 3060 days", () => {
    const d = settlementDates.dateFromDays("30/60", new Date(2026, 11, 1));
    expect(d.getFullYear()).toBe(2035);
  });
  it("under offer counts as sold-ish but not as dead and not as exchanged", () => {
    expect(listingStatus.isSoldish({ statusText: "under offer" })).toBe(true);
    expect(listingStatus.isDeadListing("under offer")).toBe(false);
    expect(listingStatus.isExchanged({ statusText: "under offer" })).toBe(false);
  });
});
