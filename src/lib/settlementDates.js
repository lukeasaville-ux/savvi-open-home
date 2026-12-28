// Settlement and approval date rules. Moved verbatim out of App.jsx (slice 1); behaviour is pinned by tests/slice1.test.js.

// VIC public holidays (keep in sync with the offer-form list in n8n workflow CRxlBNxElQhP1O13).
export const VIC_HOLS=["2026-09-25","2026-11-03","2026-12-25","2026-12-28","2027-01-01","2027-01-26","2027-03-08","2027-03-26","2027-03-29","2027-06-14","2027-11-02","2027-12-27","2027-12-28","2028-01-03","2028-01-26"];
export const _iso=d=>d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
export const _isVicHol=d=>VIC_HOLS.indexOf(_iso(d))>-1;
// Settlement/approval date rule (Luke): N days from the base date; a Saturday moves back to
// Friday, a Sunday forward to Monday; then a VIC public holiday pushes to the next business day.
export function adjustBizDay(d){ const g=d.getDay(); if(g===6) d.setDate(d.getDate()-1); else if(g===0) d.setDate(d.getDate()+1); let gd=0; while(_isVicHol(d)&&gd++<21){ d.setDate(d.getDate()+1); const gg=d.getDay(); if(gg===6) d.setDate(d.getDate()+2); else if(gg===0) d.setDate(d.getDate()+1); } return d; }
export function dateFromDays(days, base){ const n=parseInt(String(days).replace(/[^0-9]/g,""),10); if(!n) return null; const d=new Date((base||new Date()).getTime()); d.setHours(0,0,0,0); d.setDate(d.getDate()+n); return adjustBizDay(d); }
export const fmtContractDate=d=>d?d.toLocaleDateString("en-AU",{weekday:"short",day:"numeric",month:"long",year:"numeric"}):"";
// "60 days" -> a real settlement date string; a legacy date string is returned unchanged.
export function computeSettleDate(periodOrDate, base){ const m=String(periodOrDate||"").match(/(\d+)\s*days?/i); if(!m) return String(periodOrDate||""); return fmtContractDate(dateFromDays(m[1], base)); }
// Loose date text -> ISO yyyy-mm-dd for a date <input>, or "" for phrases like "on signing".
export function isoFromLoose(s){ const t=String(s||"").trim(); if(!t||/sign|settle|day of sale|possession|within/i.test(t)) return ""; const d=new Date(t); if(isNaN(d.getTime())) return ""; const z=new Date(d.getTime()-d.getTimezoneOffset()*60000); return z.toISOString().slice(0,10); }
// ISO yyyy-mm-dd -> the contract's long date label ("Fri 10 December 2026").
export function niceFromIso(iso){ if(!iso) return ""; const d=new Date(iso+"T00:00:00"); return isNaN(d.getTime())?"":fmtContractDate(d); }
