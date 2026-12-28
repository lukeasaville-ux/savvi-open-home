// @vitest-environment jsdom
// One screen failing to draw must not blank the whole app.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createElement as h, act } from "react";
import { createRoot } from "react-dom/client";
import ErrorBoundary from "../src/lib/ErrorBoundary.jsx";

globalThis.IS_REACT_ACT_ENVIRONMENT = true;
const Broken = () => { throw new Error("screen blew up"); };
const Fine = () => h("p", null, "all good");
let host, root, noise;
beforeEach(() => { host = document.createElement("div"); document.body.appendChild(host); root = createRoot(host); noise = vi.spyOn(console, "error").mockImplementation(() => {}); });
afterEach(() => { act(() => root.unmount()); host.remove(); noise.mockRestore(); });

describe("the safety net around the app", () => {
  it("stays out of the way while the app is working", () => {
    act(() => root.render(h(ErrorBoundary, null, h(Fine))));
    expect(host.textContent).toBe("all good");
    expect(host.querySelector("[role=alert]")).toBeNull();
  });
  it("shows a message and a Reload button when a screen throws, instead of a blank page", () => {
    act(() => root.render(h(ErrorBoundary, null, h(Broken))));
    expect(host.querySelector("[role=alert]")).not.toBeNull();
    expect(host.textContent).toContain("This Screen Hit A Problem.");
    expect(host.querySelector("button").textContent).toBe("Reload");
  });
  it("Reload does what it says", () => {
    const onReload = vi.fn();
    act(() => root.render(h(ErrorBoundary, { onReload }, h(Broken))));
    act(() => host.querySelector("button").click());
    expect(onReload).toHaveBeenCalledTimes(1);
  });
  it("without the net, the same failure leaves nothing on the page", () => {
    expect(() => act(() => root.render(h(Broken)))).toThrow("screen blew up");
    expect(host.textContent).toBe("");
  });
  it("its wording follows the copy rules", () => {
    act(() => root.render(h(ErrorBoundary, null, h(Broken))));
    expect(host.textContent).not.toContain(String.fromCharCode(0x2014));
  });
});
