import { defineConfig } from "vitest/config";
// Tests run in plain Node unless a file asks for a browser-like page. The app's own build config is untouched.
export default defineConfig({
  esbuild: { jsx: "automatic" },
  test: { include: ["tests/**/*.test.{js,jsx}"], environment: "node" },
});
