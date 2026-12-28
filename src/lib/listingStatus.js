// Listing status helpers. Moved verbatim out of App.jsx (slice 1); behaviour is pinned by tests/slice1.test.js.

// A listing is "dead" for buyer-surfacing once it's sold/settled/withdrawn/off-market/leased.
// Blank or unknown status counts as LIVE, so we never hide a buyer we're unsure about.
// (Deliberately NOT treating "under offer" as dead, backup buyers on an under-offer
// property are still live prospects; flip this if Luke wants them hidden too.)
export function isDeadListing(s){ return ["sold","settled","sold pending settlement","withdrawn","off-market","off market","leased","rented"].includes(String(s||"").toLowerCase().trim()); }
export const SV_NOT_ACTIVE=["sold","settled","sold pending settlement","withdrawn","off-market","under offer"];
// A listing is "sold-ish" (has a purchaser + sale record) once it is sold, exchanged
// (pending settlement) or under offer. Buyer-matching is pointless once sold, so the open screen
// swaps the "Matching buyers" button for a "Sale details" dropdown for these.
export const SOLDISH = ["sold","settled","sold pending settlement","under offer"];
export const isSoldish = oh => SOLDISH.includes(String(oh?.statusText||"").toLowerCase().trim());
export const isExchanged = oh => ["sold","settled","sold pending settlement"].includes(String(oh?.statusText||"").toLowerCase().trim());
