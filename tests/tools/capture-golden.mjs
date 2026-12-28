// Records what the helpers did while they still lived inside src/App.jsx at a pinned commit.
// Run:  TZ=Australia/Melbourne node tests/tools/capture-golden.mjs
// The output (tests/golden/slice1.json) is the "before" picture the tests compare against.
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { CASES, revive, freeze } from "./slice1-cases.mjs";

export const PINNED = "a720399"; // the last release before any code was moved
export const NAMES = ["toE164AU", "smsNumberOk", "emailOk", "phoneKey", "isDeadListing", "SV_NOT_ACTIVE", "SOLDISH", "isSoldish", "isExchanged",
  "VIC_HOLS", "_iso", "_isVicHol", "adjustBizDay", "dateFromDays", "fmtContractDate", "computeSettleDate", "isoFromLoose", "niceFromIso"];

// The exact source text of one top-level declaration: a one-liner, or a block that ends at a line holding only "}".
export function declText(lines, name) {
  const re = new RegExp("^(?:const|function)\\s+" + name.replace(/[$]/g, "\\$") + "\\b");
  const hits = lines.map((l, i) => (re.test(l) ? i : -1)).filter(i => i >= 0);
  if (hits.length !== 1) throw new Error(name + ": expected one top-level declaration, found " + hits.length);
  const i = hits[0];
  if (/^function\b/.test(lines[i]) && !/\}\s*$/.test(lines[i])) {
    let j = i + 1; while (j < lines.length && lines[j] !== "}") j++;
    return lines.slice(i, j + 1).join("\n");
  }
  return lines[i];
}

export function loadFrom(source) {
  const lines = source.split("\n");
  const body = NAMES.map(n => declText(lines, n)).join("\n");
  return { text: body, api: new Function(body + "\nreturn {" + NAMES.join(",") + "};")() };
}

export function runAll(api) {
  const out = {};
  for (const [fn, rows] of Object.entries(CASES)) {
    out[fn] = rows.map(args => {
      try { return { args, result: freeze(api[fn](...args.map(revive))) }; }
      catch (e) { return { args, threw: String(e && e.message) }; }
    });
  }
  return out;
}

if (import.meta.url === "file://" + process.argv[1]) {
  const src = execFileSync("git", ["show", PINNED + ":src/App.jsx"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  const { api } = loadFrom(src);
  const lines = src.split("\n");
  const source = Object.fromEntries(NAMES.map(n => [n, declText(lines, n)]));
  const golden = { pinned: PINNED, tz: process.env.TZ || "", source, constants: { SV_NOT_ACTIVE: api.SV_NOT_ACTIVE, SOLDISH: api.SOLDISH, VIC_HOLS: api.VIC_HOLS }, results: runAll(api) };
  writeFileSync(new URL("../golden/slice1.json", import.meta.url), JSON.stringify(golden, null, 1) + "\n");
  const n = Object.values(golden.results).reduce((a, r) => a + r.length, 0);
  console.log("golden written: " + Object.keys(golden.results).length + " functions, " + n + " cases, from " + PINNED);
}
