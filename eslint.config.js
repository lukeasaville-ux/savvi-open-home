// The release gate's code check. Deliberately narrow: only rules that catch real faults (a name that does not exist,
// a hook called the wrong way, a value defined twice). Style is not policed here.
import globals from "globals";
import reactHooks from "eslint-plugin-react-hooks";

const faults = {
  "no-undef": "error", "no-dupe-keys": "error", "no-dupe-args": "error", "no-const-assign": "error", "no-func-assign": "error",
  "no-import-assign": "error", "no-dupe-else-if": "error", "no-duplicate-case": "error", "no-unsafe-negation": "error",
  "no-self-assign": "error", "use-isnan": "error", "valid-typeof": "error", "no-unreachable": "error", "getter-return": "error",
  "no-obj-calls": "error", "no-setter-return": "error", "no-compare-neg-zero": "error", "no-dupe-class-members": "error",
};

export default [
  { ignores: ["dist/**", "node_modules/**", "prototype/**", "public/**"] },
  {
    files: ["src/**/*.{js,jsx}"],
    languageOptions: { ecmaVersion: 2023, sourceType: "module", parserOptions: { ecmaFeatures: { jsx: true } }, globals: { ...globals.browser } },
    plugins: { "react-hooks": reactHooks },
    linterOptions: { reportUnusedDisableDirectives: "off" },
    rules: { ...faults, "react-hooks/rules-of-hooks": "error" },
  },
  {
    // New code is held to a higher bar than the code it was lifted from.
    files: ["src/domain/**/*.js", "src/lib/ErrorBoundary.jsx", "tests/**/*.{js,jsx,mjs}", "*.config.js"],
    languageOptions: { ecmaVersion: 2023, sourceType: "module", parserOptions: { ecmaFeatures: { jsx: true } }, globals: { ...globals.node, ...globals.browser } },
    rules: { ...faults, "no-unused-vars": ["error", { args: "after-used" }], "prefer-const": "error", eqeqeq: ["error", "always", { null: "ignore" }] },
  },
];
