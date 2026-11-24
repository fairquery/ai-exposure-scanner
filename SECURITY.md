# Security and politeness

This Actor is **strictly passive**. It only reads content that is already public and never attempts
to gain access it does not have.

## What it will never do
- No port scans, host discovery or service fingerprinting.
- No logins, credential use, session replay or auth of any kind against a target.
- No exploiting, payload injection, SQLi/XSS probing or any active attack.
- No fuzzing, no directory/endpoint brute forcing, no wordlists.
- No writing, deleting or modifying anything on a target.

## Request discipline
- **robots.txt is respected** for page crawling (RFC 9309: 4xx = allowed, 5xx/unreachable =
  disallowed, `Crawl-delay` honoured, overly long delays skip the host).
- **Well-known-file checks are single requests** — each path is fetched **at most once** per domain,
  only if robots.txt allows, and only reported when a 200 response also matches a content signature.
  The full, fixed list is documented in the README; there is nothing hidden.
- Honest identification: `User-Agent: FairqueryExposureScanner/1.0 (+https://getfairquery.com;
  info@getfairquery.com)` and robots agent `FairqueryExposureScanner`.
- Per-host serial requests with a minimum gap; GitHub's own API uses a separate, faster fetcher since
  it is an API, not a third-party site.
- **Kill switch**: on a 403 or 429 from a host, the Actor stops contacting that host for the rest of
  the run.

## Network safety (SSRF protection)
- DNS is resolved and **pinned**; the resolved IP is re-checked on every hop.
- **Private, loopback, link-local and other non-public ranges are refused.**
- Only ports **80 and 443** are allowed.

## Secrets handling
- Findings are **masked at the source**: only type, file, line and a redacted preview (first
  and last two characters plus length) are ever emitted. **Full secret values are never written to
  the dataset, logs or output.**
- Each finding is flagged **likely-valid** vs **likely-test/placeholder** (by path and Shannon
  entropy) so reviewers can triage, but every finding should still be verified by a human.
- A `githubToken` supplied by the user is used only for GitHub API auth and is **never logged**.

## Honest claims
A clean report means "we found nothing public in what we checked, at scan time" — not that the target
is secure or "certified AI-safe." The scan is a snapshot of public exposure, nothing more.

## Reporting
Found a problem in the Actor itself? Email info@getfairquery.com.
