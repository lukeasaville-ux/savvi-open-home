import { Component } from "react";

// The last line of defence. Without it, one screen throwing while it draws leaves the whole app as a blank page.
// With it, the person sees what happened and a way back. It changes nothing while the app is working.
export default class ErrorBoundary extends Component {
  constructor(props) { super(props); this.state = { failed: false }; }
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(err, info) { try { console.error("[savvi] a screen failed to draw", err, info && info.componentStack); } catch { /* nothing more to do */ } }
  render() {
    if (!this.state.failed) return this.props.children;
    const reload = this.props.onReload || (() => window.location.reload());
    return (
      <div role="alert" style={{ minHeight: "100dvh", display: "flex", flexDirection: "column", justifyContent: "center", gap: 18, padding: "32px 24px", background: "#FFF4D5", color: "#311E10", fontFamily: "'Neue Haas Unica Pro','Inter Variable',system-ui,sans-serif" }}>
        <h1 style={{ margin: 0, fontSize: 30, lineHeight: 1.1, fontWeight: 500 }}>This Screen Hit A Problem.</h1>
        <p style={{ margin: 0, fontSize: 16, lineHeight: 1.45, maxWidth: 440 }}>Anything already saved is safe. Reload to carry on. If it happens again, let us know which screen it was.</p>
        <button type="button" onClick={reload} style={{ alignSelf: "flex-start", minHeight: 52, padding: "0 26px", background: "#311E10", color: "#FFF4D5", border: "1px solid #311E10", borderRadius: 0, fontSize: 16, fontWeight: 500, fontFamily: "inherit", cursor: "pointer" }}>Reload</button>
      </div>
    );
  }
}
