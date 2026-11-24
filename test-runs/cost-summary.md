# AI Exposure Scanner — measured cost per scan

All figures are from real runs of the **private** Actor `rhe8g1yc9oNdSfBPj` (build 1.0.5) on the
Apify platform. This account is billed compute at **$0.20 / compute unit (CU)**. "Platform cost"
below is the Apify `usageTotalUsd` for the run (compute + proxy + data), i.e. what the run costs us
to operate, independent of what we would charge the customer.

| Run | Target | Memory | Requests | Run time | Compute (CU) | Platform cost (USD) |
|-----|--------|--------|----------|----------|--------------|---------------------|
| `03-domain-only` J1TRlhrcDB0ffuugz | 1 domain (fairquery.github.io), 5 website checks | 512 MB | 21 | 44.4 s | 0.00617 | **$0.000363** |
| `04-org-only` QIn42q9CWbfkuTpTc | 1 GitHub org (fairquery), 13 repos, secrets only | 512 MB | 344 | 85.4 s | 0.01185 | **$0.001800** |
| `02-fairquery` H8VB6ritZdzOcky8L | 1 domain + 1 org (all checks) | 512 MB | ~365 | 127 s | ~0.0176 | ~$0.00353 |
| `05-public-verify` ZmL7QFXRmbltkKp8S | public build 1.0.6: getfairquery.com + fairquery org (14 repos), all checks | 512 MB | 406 | 136 s | 0.0188 | $0.00401 |
| `06-public-verify` KF83rd80zNUKoM4oy | public build 1.0.7: getfairquery.com + fairquery org (15 repos), all checks | 512 MB | 447 | 146 s | 0.0203 | $0.00407 |

## Unit economics

- **Per domain scanned** (all website/DNS checks): ≈ **$0.00036**.
- **Per repo scanned** (list + tree + candidate file fetches): `$0.0018 / 13` ≈ **$0.00014**.
- **Per finding reported**: a dataset write is negligible, ≈ **$0.000005**.

These are an order of magnitude below the proposed list prices (see
`research/pricing-proposal.md`), so every event clears cost with a wide margin even on small scans.

## Notes

- The GitHub fetcher runs at a 250 ms gap (GitHub's own API, not a third-party site), which keeps
  org scans fast; website checks keep the slower default per-host delay.
- `maxRepoFiles` is capped at 40 strong-candidate files per repo, so cost per repo stays bounded
  regardless of repo size.
- Raw file bytes are read from `raw.githubusercontent.com`, which is off the GitHub API rate limit,
  so an unauthenticated scan still completes; a `githubToken` only raises the rate ceiling.

## Public verification runs (pricing live)

`ZmL7QFXRmbltkKp8S`: SUCCEEDED, score 61/100 (D), 11 findings. Charged events: domain-scanned 1,
repo-scanned 14, finding-reported 11 = $0.039 + $0.0546 + $0.0209 = **$0.1145** to the customer, versus
$0.0040 platform cost.

`KF83rd80zNUKoM4oy` (build 1.0.7, after the DNS-error fix): SUCCEEDED, 61/100 (D), 11 findings. Charged:
domain-scanned 1, repo-scanned 15, finding-reported 11 = **$0.1184**, versus $0.0041 platform cost.

Note: both runs reported no SPF/DMARC for getfairquery.com, while public resolvers (Cloudflare, Google)
returned both records the same morning; the zone had changed that day (SOA serial 2026101812). The
platform resolver answered "no data", not an error. Re-check later before treating that as a finding.
