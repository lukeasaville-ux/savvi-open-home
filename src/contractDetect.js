// Contract-of-sale signing-field detection (client-side, pdf.js).
// Finds the signing blocks in a Victorian Contract of Sale and returns
// DocuSeal-ready signature/date fields with coordinates taken from the real
// text positions. Handles the common standard forms:
//
//   * 2019 REIV "Contract of Sale of Land" — "SIGNED BY THE PURCHASER:" with an
//     inline dotted signature line and "on __/__/20xx" date.
//   * 2025 LIV/REIV contract — "SIGNED BY THE PURCHASER:" header, then
//     "Signature of individual/director/..." lines and "SIGNED on __/__/__".
//   * Section 32 vendor statement — "Vendor's/Purchaser's signature" or
//     "Signature of the vendor/purchaser" above/beside an underscore line.
//
// Role (Vendor vs Purchaser) comes from the nearest "SIGNED BY THE <ROLE>"
// header above, or from the caption itself when it names the party.
// Output coords are RATIOS of the page (top-left origin), page 1-indexed.

let _pdfjs = null;
async function pdfjs() {
  if (_pdfjs) return _pdfjs;
  const lib = await import("pdfjs-dist/build/pdf.mjs");
  try {
    const workerUrl = (await import("pdfjs-dist/build/pdf.worker.mjs?url")).default;
    lib.GlobalWorkerOptions.workerSrc = workerUrl;
  } catch (e) { /* node/test path sets this separately */ }
  _pdfjs = lib;
  return lib;
}

export async function extractPages(data, pdfjsOverride) {
  const lib = pdfjsOverride || (await pdfjs());
  const doc = await lib.getDocument({ data, isEvalSupported: false, useSystemFonts: true }).promise;
  const pages = [];
  for (let p = 1; p <= doc.numPages; p++) {
    const page = await doc.getPage(p);
    const vp = page.getViewport({ scale: 1 });
    const W = vp.width, H = vp.height;
    const tc = await page.getTextContent();
    const items = [];
    for (const it of tc.items) {
      if (it.str == null || it.str === "") continue;
      const x = it.transform[4], yb = it.transform[5];
      items.push({ str: it.str, x0: x, x1: x + (it.width || 0), base: H - yb, h: it.height || 9 });
    }
    pages.push({ p, W, H, items });
  }
  return { numPages: doc.numPages, pages, doc };
}

// Render EVERY page to a data-URL image (no overlay) for the manual "Sign anything"
// field placer. Also returns the page's natural (scale-1) size, so the UI can turn a
// placed box's pixels back into page RATIOS (top-left origin) for DocuSeal.
// NOTE: pdf.js detaches the ArrayBuffer it is handed — pass a COPY if you still need
// the original bytes (e.g. to base64 and send).
export async function renderPageImages(data, maxW = 900) {
  const lib = await pdfjs();
  const doc = await lib.getDocument({ data, isEvalSupported: false, useSystemFonts: true }).promise;
  const out = [];
  for (let p = 1; p <= doc.numPages; p++) {
    const page = await doc.getPage(p);
    const base = page.getViewport({ scale: 1 });
    const scale = Math.min(2, maxW / base.width);
    const vp = page.getViewport({ scale });
    const canvas = document.createElement("canvas");
    canvas.width = Math.ceil(vp.width); canvas.height = Math.ceil(vp.height);
    const ctx = canvas.getContext("2d");
    await page.render({ canvasContext: ctx, viewport: vp }).promise;
    out.push({ page: p, url: canvas.toDataURL("image/jpeg", 0.82), w: canvas.width, h: canvas.height, natW: base.width, natH: base.height });
  }
  try { doc.destroy(); } catch (e) {}
  return out;
}

// Render the pages that carry fields to data-URL images with the field boxes
// drawn on top, so the agent can eyeball placement before sending.
export async function renderPreviews(doc, fields, maxW = 540) {
  const byPage = {};
  for (const f of fields) (byPage[f.page] = byPage[f.page] || []).push(f);
  const out = [];
  for (const p of Object.keys(byPage).map(Number).sort((a, b) => a - b)) {
    const page = await doc.getPage(p);
    const base = page.getViewport({ scale: 1 });
    const scale = Math.min(1.4, maxW / base.width);
    const vp = page.getViewport({ scale });
    const canvas = document.createElement("canvas");
    canvas.width = Math.ceil(vp.width); canvas.height = Math.ceil(vp.height);
    const ctx = canvas.getContext("2d");
    await page.render({ canvasContext: ctx, viewport: vp }).promise;
    for (const f of byPage[p]) {
      const a = f.area, x = a.x * vp.width, y = a.y * vp.height, w = a.w * vp.width, h = a.h * vp.height;
      const sig = f.type === "signature";
      ctx.fillStyle = sig ? "rgba(37,99,235,.10)" : "rgba(220,38,38,.10)";
      ctx.fillRect(x, y, w, h);
      ctx.strokeStyle = sig ? "#2563eb" : "#dc2626"; ctx.lineWidth = 1.5;
      ctx.strokeRect(x, y, w, h);
    }
    out.push({ page: p, url: canvas.toDataURL("image/png"), w: canvas.width, h: canvas.height });
  }
  return out;
}

// Render a CHOSEN SET of pages (the particulars we filled — price/deposit/settlement/purchaser —
// plus finance, Section 32, the signing pages, and any special-conditions annexure) to images so
// the agent can review the whole FILLED contract before sending, not just the signing blocks.
// `pages` = 1-based page numbers the fill wrote on; `pageInfo` = {1-based page: short label}.
// Signing overlays (blue signature / red date) are drawn wherever `fields` land. maxW is higher
// here (sharper) because these pages carry small particulars text the agent must actually read.
export async function renderReviewPages(doc, fields, pages, pageInfo = {}, maxW = 980) {
  const byPage = {};
  for (const f of (fields || [])) (byPage[f.page] = byPage[f.page] || []).push(f);
  const want = [...new Set([...(pages || []), ...Object.keys(byPage).map(Number)])]
    .filter(p => p >= 1 && p <= doc.numPages).sort((a, b) => a - b);
  const out = [];
  for (const p of want) {
    // Render each page in isolation: on a long image-heavy contract a single slow/failed page
    // render must NOT abort the whole preview (which would silently drop later pages, e.g. the
    // appended Special Conditions annexure). A failed page still appears as a labelled placeholder.
    try {
      const page = await doc.getPage(p);
      const base = page.getViewport({ scale: 1 });
      const scale = Math.min(2, maxW / base.width);
      const vp = page.getViewport({ scale });
      const canvas = document.createElement("canvas");
      canvas.width = Math.ceil(vp.width); canvas.height = Math.ceil(vp.height);
      const ctx = canvas.getContext("2d");
      await page.render({ canvasContext: ctx, viewport: vp }).promise;
      for (const f of (byPage[p] || [])) {
        const a = f.area, x = a.x * vp.width, y = a.y * vp.height, w = a.w * vp.width, h = a.h * vp.height;
        const sig = f.type === "signature";
        ctx.fillStyle = sig ? "rgba(37,99,235,.10)" : "rgba(220,38,38,.10)";
        ctx.fillRect(x, y, w, h);
        ctx.strokeStyle = sig ? "#2563eb" : "#dc2626"; ctx.lineWidth = 1.5;
        ctx.strokeRect(x, y, w, h);
      }
      out.push({ page: p, url: canvas.toDataURL("image/jpeg", 0.85), w: canvas.width, h: canvas.height,
        label: pageInfo[p] || "", sign: !!(byPage[p] && byPage[p].length) });
    } catch (e) {
      out.push({ page: p, url: "", w: 0, h: 0, label: pageInfo[p] || "", sign: !!(byPage[p] && byPage[p].length), failed: true });
    }
  }
  return out;
}

function toLines(items) {
  const sorted = items.slice().sort((a, b) => a.base - b.base || a.x0 - b.x0);
  const lines = [];
  for (const it of sorted) {
    let ln = lines.find(l => Math.abs(l.base - it.base) <= 3);
    if (!ln) { ln = { base: it.base, items: [] }; lines.push(ln); }
    ln.items.push(it);
  }
  for (const l of lines) {
    l.items.sort((a, b) => a.x0 - b.x0);
    l.text = l.items.map(i => i.str).join("");
    l.x0 = Math.min(...l.items.map(i => i.x0));
    l.x1 = Math.max(...l.items.map(i => i.x1));
  }
  return lines.sort((a, b) => a.base - b.base);
}

const RIGHT_MARGIN = 72;
const norm = s => s.replace(/\s+/g, " ").trim();
// a run that is only dots / underscores / dot-leaders (a write-on line)
const isLineRun = s => /[._·…]/.test(s) && /^[._·…\s]*$/.test(s) && s.replace(/\s/g, "").length >= 4;

// captions that sit NEXT TO / under a signature write-line
const CAP_GENERIC = /signature of (?:the |an? )?(individual|director|company|secretary|authorised|officer|attorney|person|signatory)/i;
const CAP_ROLE    = /signature of (?:the )?(vendor|purchaser|transferee|transferor)/i;
const CAP_XS      = /\b(vendor|purchaser)'?s signature\b/i;

// Pull a party's legal practitioner / conveyancer (name + email) out of the
// Particulars of Sale text. The block reads e.g. "Vendor's legal practitioner
// or conveyancer <Firm> <address> Email: x@y Tel: ... Ref: ..." and the next
// party's block follows. Returns {name,email}; email is what the distribution needs.
export function grabConveyancer(text, who) {
  const re = new RegExp(who + "[’'`]?s? legal practitioner(?: or conveyancer)?", "i");
  const m = re.exec(text); if (!m) return { name: "", email: "" };
  const start = m.index + m[0].length;
  // Stop the party's block at the next party / the estate-agent block / the next
  // section, so a blank block can't swallow the agent's own email further down.
  const other = who.toLowerCase() === "vendor"
    ? /purchaser[’'`]?s? (?:legal practitioner|name)\b/i
    : /vendor[’'`]?s? (?:legal practitioner|name)\b/i;
  const universal = /(?:estate agent|day of sale|special condition|general condition|important notice)\b/i;
  const rest = text.slice(start);
  let end = Math.min(rest.length, 420);
  for (const re of [other, universal]) { const mm = re.exec(rest); if (mm && mm.index < end) end = mm.index; }
  const seg = rest.slice(0, end);
  const email = (seg.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/) || [""])[0];
  let name = (seg.replace(/^[\s:]*Name[\s:]*/i, "").match(/^([^]*?)(?:\s+Address|\s+Email|\s+Tel|\s+Ref|\s{3,}|\.{4,})/i) || ["", ""])[1].trim();
  name = name.split(/\s*(?:,|\b\d)/)[0].trim();           // cut off the street address
  if (name.length > 60) name = name.slice(0, 60).trim();
  return { name, email };
}

export async function detectContractFields(data, pdfjsOverride, opts) {
  opts = opts || {};
  const nPur = Math.max(1, opts.purchasers || 1);   // real party counts, so a lone
  const nVen = Math.max(1, opts.vendors || 1);       // buyer never signs a 2nd-party row
  const { numPages, pages, doc } = await extractPages(data, pdfjsOverride);
  const fields = [];
  const push = (role, type, page, x0, y0, x1, y1) => {
    if (x1 - x0 < 30 || y1 - y0 < 6) return;               // ignore degenerate boxes
    fields.push({ role, type, page, x0, y0, x1, y1 });
  };

  // Section 32 purchaser-acknowledgement page(s): the Vendor Statement block the
  // purchaser signs/dates to confirm they received it before signing the
  // contract (and the vendor name/date/signature). These are empty table cells,
  // not dotted write-on lines, so they get their own pass.
  const ackPages = new Set();
  for (const pg of pages) {
    const flat = pg.items.map(i => i.str).join("").replace(/\s+/g, " ");
    if (/acknowledges being given this statement/i.test(flat)) ackPages.add(pg.p);
  }

  for (const pg of pages) {
    // --- Section 32 acknowledgement block (no write-on lines; cell-based) ---
    if (ackPages.has(pg.p)) {
      const W = pg.W, RM = W - 55;
      const ctr = it => it.base - (it.h || 10) / 2;         // vertical centre from top
      const anchors = pg.items
        .filter(it => it.x0 < 180 && /(vendor|purchaser)['’]s/i.test(it.str))
        .map(it => ({ role: /vendor/i.test(it.str) ? "Vendor" : "Purchaser", y: ctr(it) }));
      const roleAt = y => { let best = null, bd = 1e9; for (const a of anchors) { const d = Math.abs(a.y - y); if (d < bd) { bd = d; best = a.role; } } return best; };
      // Collect every candidate cell, then keep only the first N rows per party —
      // the printed statement has a row per possible signatory (two purchaser rows,
      // etc.), so a single buyer must not be asked to sign the empty 2nd row.
      // Geometry for a Section 32 acknowledgement signing row. The signature sits ON the
      // printed underline as a compact rectangle over the left half of the row (not the old
      // full-width band), and the date stamps immediately to its right on the same line —
      // mirroring how the vendor has already hand-signed and dated above. Universal across
      // editions: anchored to the "…'s signature" caption, with the underline a fixed drop
      // below it (these cells carry no dotted write-on line to measure against).
      const SIG_W = (RM - 165) * 0.5;      // half the old full-row width
      const SIG_H = 39;                    // ~1.5x the old 26pt height
      const LINE_DY = 21;                  // caption centre -> signing cell (44 overshot a full row into the next party)
      const cells = [];
      for (const it of pg.items) {
        const s = it.str.replace(/\s+/g, " ").trim().toLowerCase().replace(/:/g, "");
        const y = ctr(it);
        // Match a bare "signature" OR a combined "<role>'s signature" caption — some
        // contract editions (e.g. the REIV Vendor Statement) emit the whole caption as a
        // single text item, so an exact === "signature" check silently misses it and the
        // purchaser's signing box never appears. The date box is derived from the signature
        // (same row, just to the right) rather than from the "Date" label, which sits up on
        // the name row — so the stamped date lands on the signing line, beside the signature.
        if (it.x0 < 200 && /(^|\s)signature$/.test(s)) {
          const role = /vendor/.test(s) ? "Vendor" : /purchaser/.test(s) ? "Purchaser" : roleAt(y);
          if (role) {
            const lineY = y + LINE_DY, sigX1 = 165 + SIG_W, dateX0 = sigX1 + 10;
            cells.push({ role, type: "signature", y, box: [165, lineY - SIG_H, sigX1, lineY] });
            cells.push({ role, type: "date", y, box: [dateX0, lineY - SIG_H + 4, Math.min(dateX0 + 150, W - 45), lineY] });
          }
        }
      }
      // The Section 32 Vendor Statement is signed by the VENDOR and given to the purchaser
      // BEFORE the purchaser signs (a legal precondition), so by the time it is e-sent the
      // vendor's signature already exists on it. Collect ONLY the purchaser's acknowledgement
      // here — never ask the vendor to sign/date the Vendor Statement a second time.
      const cap = { Vendor: nVen, Purchaser: nPur };
      for (const role of ["Purchaser"]) for (const type of ["signature", "date"]) {
        cells.filter(c => c.role === role && c.type === type)
          .sort((a, b) => a.y - b.y).slice(0, cap[role])
          .forEach(c => push(c.role, c.type, pg.p, c.box[0], c.box[1], c.box[2], c.box[3]));
      }
      continue;
    }

    const lines = toLines(pg.items);
    // every write-on line on the page (dots/underscores), as its own run
    const runs = [];
    for (const ln of lines) for (const it of ln.items) if (isLineRun(it.str)) runs.push({ x0: it.x0, x1: it.x1, base: ln.base });

    // nearest write-line to a caption: above within 26px (2025 layout) else
    // below within 48px (s32 layout); must overlap the caption's x-span loosely.
    const sigLineFor = (cap) => {
      const cx = (cap.x0 + cap.x1) / 2;
      const overlaps = r => r.x1 > cap.x0 - 30 && r.x0 < cap.x1 + 30;
      const above = runs.filter(r => r.base < cap.base && cap.base - r.base <= 26 && overlaps(r))
        .sort((a, b) => (cap.base - a.base) - (cap.base - b.base));
      if (above.length) return above[0];
      const below = runs.filter(r => r.base > cap.base && r.base - cap.base <= 48)
        .sort((a, b) => Math.abs((a.x0 + a.x1) / 2 - cx) - Math.abs((b.x0 + b.x1) / 2 - cx) || (a.base - b.base));
      return below[0] || null;
    };
    // place a signature for a caption: on its write-line if there is one, else
    // (a blank, unsigned contract) in the space just above the caption.
    const placeSig = (role, cap) => {
      const run = sigLineFor(cap);
      if (run) push(role, "signature", pg.p, run.x0, run.base - 18, Math.min(run.x1, pg.W - RIGHT_MARGIN), run.base);
      else push(role, "signature", pg.p, cap.x0, cap.base - 26, Math.min(cap.x0 + 200, pg.W - RIGHT_MARGIN), cap.base - 6);
    };

    let role = null;                                        // section context
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i];
      const raw = ln.text;
      const t = norm(raw);

      // --- section header (sets role) + 2019 inline dotted signature ---
      // Case-sensitive: the real header is UPPERCASE; body text ("...signed by
      // the vendor and given...") is lower-case and must not match.
      const hm = raw.match(/SIGNED BY THE (PURCHASER|VENDOR)/);
      if (hm) {
        role = hm[1] === "VENDOR" ? "Vendor" : "Purchaser";
        const dots = ln.items.filter(it => isLineRun(it.str));
        if (dots.length) {                                 // 2019 inline block
          const labelItem = ln.items.find(it => /purchaser|vendor/i.test(it.str));
          const labelEnd = labelItem ? labelItem.x1 : Math.min(...dots.map(d => d.x0));
          const sig = dots.filter(d => d.x1 > labelEnd);
          if (sig.length) {
            // The signature write-line runs from just after the label to the right
            // margin. Put the signature on the LEFT of it and the DATE to the RIGHT
            // of the signature, on the same clean dotted line. The preprinted
            // "on __/__/20__" blanks below are too cramped to stamp a DD/MM/YYYY
            // date into without it overlapping the slashes and the printed "20".
            const runX0 = Math.min(...sig.map(d => d.x0));
            const runX1 = Math.min(Math.max(...sig.map(d => d.x1)), pg.W - RIGHT_MARGIN);
            if (runX1 - runX0 >= 220) {                        // wide line: split it
              const dateW = Math.max(96, Math.min(120, (runX1 - runX0) * 0.34));
              const dateX0 = runX1 - dateW;
              push(role, "signature", pg.p, runX0, ln.base - 18, dateX0 - 14, ln.base);
              push(role, "date", pg.p, dateX0, ln.base - 16, runX1, ln.base);
            } else {                                           // narrow: sig full width,
              push(role, "signature", pg.p, runX0, ln.base - 18, runX1, ln.base);
              for (let k = i; k <= i + 1 && k < lines.length; k++) {  // date on "on __/__" line
                const on = lines[k].items.find(it => /^on\b/i.test(it.str.trim()) && (k > i || it.x0 > labelEnd - 2));
                if (!on) continue;
                const after = lines[k].items.filter(it => it.x0 >= on.x1 - 2 &&
                  (isLineRun(it.str) || /[._·/]/.test(it.str) || /\b(19|20)\d\d\b/.test(it.str)));
                if (!after.length) continue;
                const x1 = Math.max(on.x1 + 45, ...after.map(a => a.x1));
                push(role, "date", pg.p, on.x1 + 2, lines[k].base - 13, Math.min(x1, pg.W - RIGHT_MARGIN), lines[k].base); break;
              }
            }
          }
        }
        continue;
      }

      // --- 2025 / s32 signature captions ---
      // Lines can span two columns ("Name of individual   Signature of
      // individual"), so anchor to the "signature" word's own x, not the
      // whole line, to pick the correct (right-hand) write-line.
      const capBox = () => { const it = ln.items.find(w => /signature/i.test(w.str)); return it ? { x0: it.x0, x1: it.x1, base: ln.base } : ln; };
      let cm = t.match(CAP_XS) || t.match(CAP_ROLE);
      if (cm) { placeSig(/vendor|transferor/i.test(cm[1]) ? "Vendor" : "Purchaser", capBox()); continue; }
      cm = t.match(CAP_GENERIC);
      if (cm) {
        // Company execution block ("Signature of director / secretary"): only mark it up when a
        // company is actually signing. For an individual purchaser/vendor (the norm) these
        // boxes don't apply, so skip them rather than asking a person to sign as a director.
        if (/director|secretary|company|officer/i.test(cm[1]) && !opts.purchaserIsCompany) continue;
        placeSig(role || "Purchaser", capBox()); continue;
      }

      // --- 2025 date: "SIGNED on ……/……/……" ---
      if (/^SIGNED on\b/i.test(t) || /^SIGNED\s*$/i.test(t)) {
        const on = ln.items.find(it => /^on[\s.·]/i.test(it.str)) || ln.items.find(it => /[._·]{3,}/.test(it.str) && it.x0 > ln.x0 + 20);
        if (on && role) push(role, "date", pg.p, on.x0 + (/(^on)/i.test(on.str) ? 15 : 0), ln.base - 13, Math.min(on.x1, pg.W - RIGHT_MARGIN), ln.base);
      }
    }
  }

  // de-dup near-identical boxes (same role/type/page, close position)
  const uniq = [];
  for (const f of fields) {
    if (!uniq.some(g => g.role === f.role && g.type === f.type && g.page === f.page &&
      Math.abs(g.y0 - f.y0) < 8 && Math.abs(g.x0 - f.x0) < 10)) uniq.push(f);
  }

  const areas = uniq.map(f => {
    const pg = pages[f.page - 1];
    return { role: f.role, type: f.type, page: f.page,
      area: { x: f.x0 / pg.W, y: f.y0 / pg.H, w: (f.x1 - f.x0) / pg.W, h: (f.y1 - f.y0) / pg.H, page: f.page } };
  });
  // Legal practitioner / conveyancer for each party, from the Particulars of Sale.
  const allText = pages.map(pg => pg.items.map(i => i.str).join(" ")).join(" ").replace(/\s+/g, " ");
  const conveyancers = { vendor: grabConveyancer(allText, "vendor"), purchaser: grabConveyancer(allText, "purchaser") };
  return { numPages, fields: areas, roles: [...new Set(areas.map(a => a.role))], raw: uniq, conveyancers, _doc: doc };
}
