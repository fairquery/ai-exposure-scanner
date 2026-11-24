import { type AiPolicy,analyzeAiPolicy } from './aicrawlers.js';
import { checkEmailAuth } from './emailauth.js';
import { fetchRaw, fetchTree, hitToFinding, listPublicRepos, pickFiles, type Repo } from './github.js';
import { type Fetcher, HttpError } from './http.js';
import type { Input } from './input.js';
import { scanText } from './secrets.js';
import type { Category, Finding } from './types.js';
import { checkSecurityHeaders, checkSecurityTxt, checkSourceMaps, fetchText, findContactData } from './web.js';
import { checkWellKnown } from './wellknown.js';

export interface DomainScan {
    domain: string;
    findings: Finding[];
    ai_policy: AiPolicy['summary'] | null;
    email_auth: { spf: string | null; dmarc: string | null } | null;
    notes: string[];
    reachable: boolean;
}

const want = (checks: Category[], c: Category) => checks.includes(c);

/** Passive scan of one domain. Only GETs the homepage, a few well-known files (each once), and DNS TXT records. */
export async function scanDomain(f: Fetcher, domain: string, input: Input): Promise<DomainScan> {
    const origin = `https://${domain}`;
    const findings: Finding[] = [];
    const notes: string[] = [];
    let aiSummary: AiPolicy['summary'] | null = null;
    let emailAuth: { spf: string | null; dmarc: string | null } | null = null;

    const home = await fetchText(f, origin).catch((e) => {
        notes.push(`homepage not reachable: ${e instanceof Error ? e.message : String(e)}`);
        return null;
    });
    const reachable = !!home?.ok;
    if (home?.ok) {
        if (want(input.checks, 'headers')) findings.push(...checkSecurityHeaders(origin, home.headers));
        if (want(input.checks, 'data_exposure')) {
            findings.push(...findContactData(origin, home.body));
            findings.push(...(await checkSourceMaps(f, origin, home.body)));
        }
    } else if (home) {
        notes.push(`homepage returned HTTP ${home.status}`);
    }

    if (want(input.checks, 'ai_policy') || want(input.checks, 'data_exposure')) {
        const robots = await fetchText(f, `${origin}/robots.txt`);
        const aiTxt = (await fetchText(f, `${origin}/ai.txt`))?.ok ?? false;
        const llmsTxt = (await fetchText(f, `${origin}/llms.txt`))?.ok ?? false;
        const secTxt = (await fetchText(f, `${origin}/.well-known/security.txt`)) ?? (await fetchText(f, `${origin}/security.txt`));
        if (want(input.checks, 'ai_policy')) {
            const pol = analyzeAiPolicy(origin, robots?.ok ? robots.body : null, aiTxt, llmsTxt, home?.body ?? null);
            findings.push(...pol.findings);
            aiSummary = pol.summary;
        }
        if (want(input.checks, 'data_exposure')) findings.push(...checkSecurityTxt(origin, secTxt?.ok ?? false));
    }

    if (want(input.checks, 'exposed_files')) {
        const wk = await checkWellKnown(f, origin);
        findings.push(...wk.findings);
        for (const s of wk.skipped) notes.push(`skipped ${s.path} (${s.reason})`);
    }

    if (want(input.checks, 'email_auth')) {
        try {
            const ea = await checkEmailAuth(domain);
            findings.push(...ea.findings);
            emailAuth = { spf: ea.spf, dmarc: ea.dmarc };
        } catch (e) {
            notes.push(`email auth lookup failed: ${e instanceof Error ? e.message : String(e)}`);
        }
    }

    for (const fnd of findings) fnd.meta = { ...fnd.meta, domain };
    return { domain, findings, ai_policy: aiSummary, email_auth: emailAuth, notes, reachable };
}

export interface RepoScan {
    repo: string;
    findings: Finding[];
    files_scanned: number;
}

/** Scan one public repo's candidate files for committed secrets. Raw file bytes are fetched off the GitHub API host. */
export async function scanRepo(f: Fetcher, repo: Repo, token: string | null): Promise<RepoScan> {
    const findings: Finding[] = [];
    let filesScanned = 0;
    let tree;
    try {
        tree = await fetchTree(f, repo, token);
    } catch {
        return { repo: repo.full_name, findings, files_scanned: 0 };
    }
    const seen = new Map<string, Finding>(); // collapse the same secret value repeated across a repo (e.g. a doc example key)
    for (const entry of pickFiles(tree)) {
        const body = await fetchRaw(f, repo, entry.path);
        if (body === null) continue;
        filesScanned += 1;
        for (const hit of scanText(body, entry.path)) {
            const key = `${hit.rule.id}\n${hit.secret}`;
            const prior = seen.get(key);
            if (prior) {
                const m = prior.meta as { occurrences: number; also?: string[] };
                m.occurrences += 1;
                if ((m.also ?? (m.also = [])).length < 5 && !m.also.includes(`${entry.path}:${hit.lineNumber}`)) m.also.push(`${entry.path}:${hit.lineNumber}`);
                continue;
            }
            const fnd = hitToFinding(repo, entry.path, hit);
            fnd.meta = { ...fnd.meta, occurrences: 1 };
            seen.set(key, fnd);
            findings.push(fnd);
        }
    }
    for (const fnd of findings) {
        const m = fnd.meta as { occurrences: number };
        if (m.occurrences > 1) fnd.detail += ` This exact value appears ${m.occurrences} times in the repo.`;
    }
    return { repo: repo.full_name, findings, files_scanned: filesScanned };
}

export { listPublicRepos, HttpError };
