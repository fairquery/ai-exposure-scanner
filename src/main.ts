import { Actor, log } from 'apify';

import { Billing } from './billing.js';
import { Fetcher } from './http.js';
import { gate, parseInput } from './input.js';
import { listPublicRepos,scanDomain, scanRepo } from './scan.js';
import { score } from './score.js';
import { CHARGE_EVENTS, DEFAULTS, type Finding, LIMITS, LIST_PRICES_USD, SCHEMA_VERSION, severityRank } from './types.js';

await Actor.init();

const stop = { aborting: false };
Actor.on('aborting', () => {
    stop.aborting = true;
    log.warning('Run is aborting: finishing current work and writing the summary.');
});

const startedAt = Date.now();
const nowIso = new Date().toISOString();
const raw = ((await Actor.getInput()) ?? {}) as Record<string, unknown>;
const { input, problems } = parseInput(raw);
const base = { schema_version: SCHEMA_VERSION, scanned_at: nowIso };

for (const p of problems) await Actor.pushData({ ...base, type: 'error', code: p.field === 'authorizedToScan' ? 'NOT_AUTHORIZED' : 'INVALID_INPUT', message: `${p.field}: ${p.message}` });

const verdict = gate(problems, input);
if (verdict !== 'ok') {
    const msg = problems.map((p) => `${p.field}: ${p.message}`).join('; ') || 'No target to scan.';
    await Actor.setValue('OUTPUT', { ...base, status: verdict, message: msg });
    // Without the authorization checkbox nothing is requested from any target and nothing is charged.
    if (verdict === 'not_authorized') await Actor.exit(`Nothing scanned (not charged). ${msg}`);
    else await Actor.fail(`Nothing scanned (not charged). ${msg}`);
}

const billing = new Billing();
billing.init();
const fetcher = new Fetcher({ hostDelayMs: Math.max(DEFAULTS.minHostDelayMs, input.requestDelaySecs * 1000) });
// GitHub's API and raw-content CDN are built for programmatic access; a lighter (still serial) gap keeps repo scans practical.
const githubFetcher = new Fetcher({ hostDelayMs: DEFAULTS.githubDelayMs });

const allFindings: Finding[] = [];
const minRank = severityRank(input.minSeverity);
let findingsCharged = 0;
let budgetStop = false;

/** Deliver a finding row and charge for it (respecting minSeverity and the per-run budget). */
async function deliver(fnd: Finding): Promise<void> {
    if (allFindings.length >= LIMITS.maxFindings) return;
    allFindings.push(fnd);
    if (severityRank(fnd.severity) < minRank) return;
    if (!billing.canAfford({ [CHARGE_EVENTS.findingReported]: 1 })) {
        budgetStop = true;
        return;
    }
    await Actor.pushData({ ...base, type: 'finding', ...fnd });
    await billing.charge({ [CHARGE_EVENTS.findingReported]: 1 });
    findingsCharged += 1;
}

const domainSummaries: Record<string, unknown>[] = [];
const orgSummaries: Record<string, unknown>[] = [];

// ---- domains ----
for (const domain of input.domains) {
    if (stop.aborting || budgetStop) break;
    if (!billing.canAfford({ [CHARGE_EVENTS.domainScanned]: 1 })) {
        budgetStop = true;
        break;
    }
    log.info(`Scanning domain ${domain}`);
    const res = await scanDomain(fetcher, domain, input);
    await billing.charge({ [CHARGE_EVENTS.domainScanned]: 1 });
    for (const fnd of res.findings) {
        if (budgetStop) break;
        await deliver(fnd);
    }
    domainSummaries.push({ domain, reachable: res.reachable, findings: res.findings.length, ai_policy: res.ai_policy, email_auth: res.email_auth, notes: res.notes });
}

// ---- github orgs ----
for (const org of input.githubOrgs) {
    if (stop.aborting || budgetStop) break;
    let repos;
    try {
        repos = await listPublicRepos(githubFetcher, org, { token: input.githubToken, includeForks: input.includeForks, includeArchived: input.includeArchived, maxRepos: input.maxRepos });
    } catch (e) {
        await Actor.pushData({ ...base, type: 'error', code: 'GITHUB_ERROR', message: `GitHub org ${org}: ${e instanceof Error ? e.message : String(e)}` });
        orgSummaries.push({ org, error: e instanceof Error ? e.message : String(e) });
        continue;
    }
    log.info(`GitHub ${org}: scanning ${repos.length} public repo(s)${input.githubToken ? '' : ' (unauthenticated: 60 API requests/hour limit)'}`);
    let reposScanned = 0;
    let orgFindings = 0;
    for (const repo of repos) {
        if (stop.aborting || budgetStop) break;
        if (!billing.canAfford({ [CHARGE_EVENTS.repoScanned]: 1 })) {
            budgetStop = true;
            break;
        }
        const rs = await scanRepo(githubFetcher, repo, input.githubToken);
        await billing.charge({ [CHARGE_EVENTS.repoScanned]: 1 });
        reposScanned += 1;
        for (const fnd of rs.findings) {
            if (budgetStop) break;
            await deliver(fnd);
            orgFindings += 1;
        }
    }
    orgSummaries.push({ org, repos_found: repos.length, repos_scanned: reposScanned, findings: orgFindings });
}

const scored = score(allFindings);
const summary = {
    ...base,
    status: stop.aborting ? 'aborted' : budgetStop ? 'stopped_max_cost' : 'ok',
    authorized: input.authorizedToScan,
    overall_score: scored.score,
    grade: scored.grade,
    category_scores: scored.by_category,
    findings_total: allFindings.length,
    findings_charged: findingsCharged,
    findings_by_severity: scored.counts,
    domains: domainSummaries,
    github_orgs: orgSummaries,
    requests: fetcher.requests + githubFetcher.requests,
    bytes_downloaded: fetcher.bytes + githubFetcher.bytes,
    events: billing.counts,
    event_charges_usd_at_list_price: Number(
        Object.entries(billing.counts)
            .reduce((s, [e, n]) => s + (LIST_PRICES_USD[e] ?? 0) * n, 0)
            .toFixed(5),
    ),
    disclaimer: 'Passive public-footprint scan. Not a penetration test and not a guarantee that the target is secure. No "AI-safe" certification is implied.',
    duration_secs: Number(((Date.now() - startedAt) / 1000).toFixed(1)),
};
await Actor.setValue('OUTPUT', summary);
await Actor.pushData({ ...base, type: 'summary', ...summary });
log.info(`Scan complete: score ${scored.score}/100 (${scored.grade}); ${allFindings.length} finding(s), ${findingsCharged} charged.`);
await Actor.setStatusMessage(`Score ${scored.score}/100 (${scored.grade}); ${allFindings.length} findings across ${input.domains.length} domain(s) and ${input.githubOrgs.length} GitHub org(s).`);

await Actor.exit();
