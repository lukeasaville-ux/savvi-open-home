import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import ErrorBoundary from "./lib/ErrorBoundary.jsx";

createRoot(document.getElementById("root")).render(<ErrorBoundary><App /></ErrorBoundary>);

/* ── Service worker + auto-update ──────────────────────────────
   A PWA can keep running old cached code long after a new deploy. That is how
   a stale build once sent an out-of-date SMS, and how the old menu bar stayed
   on the home-screen app after it had been fixed. Two layers keep the installed
   app fresh WITHOUT ever interrupting a buyer registration:
     1. The service worker itself is re-checked for a new version on load, on
        focus and every 2 min (registration.update). A new worker activates at
        once (skipWaiting + clients.claim in sw.js); when it takes control we
        reload once so the running page matches the new cached assets.
     2. A belt-and-braces hash poll compares the live index-*.js to the one we
        are running, in case the service worker handover is slow.
   Every reload is gated on the app being idle (no sheet or success overlay
   open), so it holds while you are mid buyer registration and applies the
   moment you are back on a safe screen. */
function isBusy() {
  return !!(document.querySelector(".ov.s") || document.querySelector(".sov.on"));
}
let RELOADING = false;
function reloadWhenIdle() {
  if (RELOADING) return;
  if (isBusy()) { setTimeout(reloadWhenIdle, 4000); return; } // wait, do not nuke a form
  RELOADING = true;
  window.location.reload();
}

if (!import.meta.env.DEV && "serviceWorker" in navigator) {
  // Only reload on a controller swap if the page was already controlled, so a
  // first-ever install never triggers a needless reload.
  if (navigator.serviceWorker.controller) {
    let swapped = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (swapped) return;
      swapped = true;
      reloadWhenIdle();
    });
  }
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").then((reg) => {
      const poke = () => { reg.update().catch(() => {}); };
      poke();
      setInterval(poke, 120000);
      document.addEventListener("visibilitychange", () => { if (!document.hidden) poke(); });
    }).catch(() => {});
  });
}

function currentBundle() {
  const s = document.querySelector('script[type="module"][src*="index-"]');
  return s ? s.getAttribute("src") || "" : "";
}
async function checkForUpdate() {
  const cur = currentBundle();
  if (!cur) return;
  try {
    const html = await fetch("/?v=" + Date.now(), { cache: "no-store" }).then((r) => r.text());
    const m = html.match(/index-[A-Za-z0-9_]+\.js/);
    if (m && !cur.includes(m[0])) reloadWhenIdle();
  } catch (e) {}
}
setInterval(checkForUpdate, 120000); // every 2 min
document.addEventListener("visibilitychange", () => { if (!document.hidden) checkForUpdate(); });
