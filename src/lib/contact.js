// Phone and email helpers. Moved verbatim out of App.jsx (slice 1); behaviour is pinned by tests/slice1.test.js.

// Normalise an Australian mobile to E.164 (+61…) so the SMS gateway accepts it.
export function toE164AU(raw) {
  let s = String(raw || "").replace(/[^\d+]/g, "");   // strip spaces, dashes, parens
  if (!s) return "";
  if (s.startsWith("+")) return s;                     // already international
  if (s.startsWith("0011")) s = "+" + s.slice(4);      // AU intl dial-out prefix
  else if (s.startsWith("61")) s = "+" + s;            // 61… → +61…
  else if (s.startsWith("0")) s = "+61" + s.slice(1);  // 04xxxxxxxx → +614xxxxxxxx
  else if (s.length === 9 && s.startsWith("4")) s = "+61" + s; // 4xxxxxxxx → +614xxxxxxxx
  else s = "+" + s;                                    // fallback: assume already has country code
  if (s.startsWith("+610")) s = "+61" + s.slice(4);    // "+61 (0)4xx" written the long way
  return s;
}
// A number we can actually text: an Australian mobile, or an overseas number. Landlines and
// short or mistyped numbers are refused HERE, before anything is sent, so the app can say so.
export const smsNumberOk = raw => { const d = toE164AU(raw); return /^\+614\d{8}$/.test(d) || /^\+(?!61)\d{8,15}$/.test(d); };
export const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(e || "").trim());
// Canonical mobile key for search: digits only, with the +61 / leading 0 stripped, so
// "0404 433 897", "+61404433897" and "404433897" all match the same buyer.
export const phoneKey=s=>{ let d=String(s||"").replace(/\D/g,""); if(d.indexOf("61")===0) d=d.slice(2); if(d[0]==="0") d=d.slice(1); return d; };
