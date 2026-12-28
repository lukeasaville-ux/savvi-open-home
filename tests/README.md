# Tests

Run everything the release gate runs:

```bash
npm run check
```

That is lint, type check, tests, then the build, in that order. Any failure stops the rest.

The gate lives inside `npm run build` itself. Both workflows (`ci.yml` on every branch, `deploy.yml` on main) already
call `npm run build`, so a failing check stops them before anything is built or published. `npm run build:only`
skips the checks for local experiments; no workflow uses it.

| File | What it proves |
|---|---|
| `slice1.test.js` | Helpers moved out of `App.jsx` have the same source text and give the same answers as the pinned release (`golden/slice1.json`, 150 recorded cases). |
| `regression.test.js` | The eight business rules in `src/domain`: signing and exchange, duplicate events, deposits, commission, statuses, publishing, overwrites, permissions. |
| `errorBoundary.test.jsx` | One screen failing to draw shows a message and a Reload button instead of a blank page. |

Rules for new tests: synthetic data only, never a real person, number or address. No network. Tests run in Melbourne time.

To move more code out of `App.jsx`: add the names and inputs to `tools/slice1-cases.mjs` (or a new slice file), run
`TZ=Australia/Melbourne node tests/tools/capture-golden.mjs` BEFORE moving anything, then move the code word for word.
