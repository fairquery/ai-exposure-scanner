# AI Exposure Scanner — pricing proposal

> **STATUS: APPLIED on 2026-10-18.** Approved by the owner on 2026-10-18 and configured on the
> Actor the same day: pay-per-event, events only, no start fee, no Standby, LIMITED_PERMISSIONS.
> `domain-scanned` **$0.039**, `repo-scanned` **$0.0039**, `finding-reported` **$0.0019**.
> The Actor is public at https://apify.com/fairquery/ai-exposure-scanner (current build 1.0.7).
> Verification runs on the public builds (getfairquery.com + fairquery org), both SUCCEEDED and
> charged exactly the OUTPUT estimate at list price:
> - `ZmL7QFXRmbltkKp8S` (1.0.6): 1 × domain-scanned, 14 × repo-scanned, 11 × finding-reported = **$0.1145**
> - `KF83rd80zNUKoM4oy` (1.0.7): 1 × domain-scanned, 15 × repo-scanned, 11 × finding-reported = **$0.1184**

## Model: pay-per-event (PPE), events only

No monthly plan, no Actor-start fee, no Standby. The customer pays only for what the scan measures.

| Event | Approved price (USD) | Measured platform cost | Gross margin at list |
|-------|----------------------|------------------------|----------------------|
| `domain-scanned` | **$0.039** | ~$0.00036 | ~99% |
| `repo-scanned` | **$0.0039** | ~$0.00014 | ~96% |
| `finding-reported` | **$0.0019** | ~$0.000005 | ~99.7% |

All three sit just under a round number ($0.04 / $0.004 / $0.002) — standard charm/psychological
price points — while still clearing measured cost by a wide margin (see `test-runs/cost-summary.md`).

### What a typical scan costs the customer

- **One domain, no GitHub**: $0.039 + findings. A clean domain with ~6 findings ≈ **$0.05**.
- **One org, ~15 repos**: $0.039 (if a domain is also given) + 15 × $0.0039 + findings ≈ **$0.13–0.20**.
- **Domain + 50 repos**: $0.039 + 50 × $0.0039 + ~25 findings × $0.0019 ≈ **$0.28**.

A full public-footprint report for well under a dollar, versus the subscriptions below.

## Competitor landscape (with sources, retrieved 2026-10-18)

### SaaS platforms (subscription, not per-scan)
- **GitGuardian** — free up to 25 developers; **$18 / active developer / month** for 26–100 devs;
  custom above that. AWS Marketplace lists a 25-dev Business block at **$5,500 / year** (~$220/mo).
  Sources: https://www.gitguardian.com/pricing ,
  https://www.trustradius.com/products/gitguardian-internal-monitoring/pricing ,
  https://aws.amazon.com/marketplace/pp/prodview-mrmulzykamba6
- **UpGuard BreachSight** — priced by company size: **$250/mo** (0–99 employees), **$500/mo**
  (100–999), **$2,000/mo** (1,000–9,999), quote above. Vendor Risk is **$30 / vendor / month** after
  5 free. Source: https://help.upguard.com/en/managing-self-service-billing-in-upguard ,
  https://www.upguard.com/pricing
- **Nightfall AI** — annual, **per-user** pricing with data-volume add-ons; rates not public, contact
  sales (free 7-day trial). Source: https://www.nightfall.ai/pricing

These are continuous-monitoring platforms for security teams. Our Actor is not a competitor to them;
it is a **cheap, on-demand snapshot** for anyone who just wants to see their public exposure once or
on a schedule, with no seat or contract.

### Apify Store scanners (closest comparables, PPE, retrieved 2026-10-18 via Apify API)
- `anshumanatrey/gitleaks-github-secret-scanner` — $0.01 Actor start + **$0.02 per repo scanned**.
- `ntriqpro/gitleaks-secret-scanner` — per "secret found" event.
- `q_services/frontend-secret-exposure-scanner` — $0.01 start + **$0.005 per page**.
- `smart-digital/website-security-vulnerability-audit` — $0.01 start + **$0.02 per page audited**.
- `ryanclinton/personal-data-exposure-report` — **$1 per report** + $3 per removal.

### Positioning
- Our **repo-scanned $0.0039** is ~5× cheaper than the closest repo-scan competitor ($0.02/repo),
  and we charge **no Actor-start fee**.
- Our **domain-scanned $0.039** bundles five check categories (exposed files, AI-crawler policy,
  data-exposure hints, security headers, email auth) into one event, versus $0.02 per single page
  audit elsewhere — competitive for a whole-domain report.
- Charging a small `finding-reported` fee aligns our revenue with delivered value (we only earn on
  findings we actually surface) and is cheaper per finding than the $1/report model.

## Guardrails
- Prices are **live** (applied 2026-10-18). Changing them on a public Actor needs the Store notice period.
- `maxTotalChargeUsd` is honoured by the Actor so a runaway scan cannot over-charge.
- If list prices change, re-check they stay above the measured costs in `test-runs/cost-summary.md`.
