# Development

## Layout
- `src/types.ts` — version, user agents, severities/weights, categories, charge events, list prices
  (the live pay-per-event prices, used for the OUTPUT estimate), limits and shared interfaces.
- `src/secrets.ts` — detection rules, Shannon entropy, `redact()` (never emits a full secret),
  `scanText()` with likely-valid/likely-test classification.
- `src/github.ts` — list public repos (orgs then users, paginated), fetch tree, pick candidate files,
  fetch raw bytes from `raw.githubusercontent.com`, map hits to findings.
- `src/wellknown.ts` — the fixed well-known path list with per-path content signatures; single
  request each, robots-respected.
- `src/aicrawlers.ts` — AI bot table (train vs search) and robots/ai.txt/llms.txt/meta analysis.
- `src/web.ts` — security headers, masked contact data, source-map check, security.txt, text fetch.
- `src/emailauth.ts` — SPF/DMARC via DNS TXT.
- `src/score.ts` — scoring, grade and per-category scores.
- `src/input.ts` — input parsing, authorization gate, target normalization, private-target rejection.
- `src/scan.ts` — `scanDomain` and `scanRepo` (with per-repo dedup of identical secret values).
- `src/http.ts` — the shared polite fetcher (SSRF guard, robots, kill switch, conditional GET).
- `src/main.ts` — orchestration, PPE charging, delivery honouring minSeverity and budget.

## Scripts
- `npm run build` — tsc (NodeNext).
- `npm run lint` — eslint (@apify config). Must be 0 errors.
- `npm test` — vitest unit tests against local fixtures (`test/fixtures/`), including planted fake
  secrets and exposed files. Network is faked via `test/helpers.ts`.

## Local vs platform
- On the box, DNS resolves every public name to a benchmark IP (198.18.0.1) and `resolveTxt` returns
  no data, so **real network scans run on the Apify platform**, not locally. Unit tests use fixtures.
- Deployed to the Apify Actor `rhe8g1yc9oNdSfBPj` (public as
  [fairquery/ai-exposure-scanner](https://apify.com/fairquery/ai-exposure-scanner)) as source files.
  Pricing is configured on the platform (pay per event: `domain-scanned` $0.039, `repo-scanned`
  $0.0039, `finding-reported` $0.0019, no start fee); `LIST_PRICES_USD` mirrors it for the estimate.
- `test-runs/` holds `run.py` (`APIFY_TOKEN` from the environment, never printed), the inputs,
  per-run datasets/OUTPUT/logs from scans of our own domain and GitHub org, and `cost-summary.md`.

## Rules
- Scan only Fairquery-owned targets in tests (our domain and the `fairquery` GitHub org).
- A run without `authorizedToScan` stops before any request to a target, writes one
  `NOT_AUTHORIZED` error row and succeeds (so the Store's daily default-input test passes without
  scanning anything). A run with no target fails. Neither is charged.
- Never print secrets; findings stay masked. Author commits as `Fairquery <info@getfairquery.com>`.
