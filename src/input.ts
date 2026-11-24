import { unsafeUrlReason } from './ssrf.js';
import { CATEGORIES, type Category, LIMITS, SEVERITIES, type Severity } from './types.js';

export interface Input {
    domains: string[];
    githubOrgs: string[];
    githubToken: string | null;
    authorizedToScan: boolean;
    checks: Category[];
    includeForks: boolean;
    includeArchived: boolean;
    maxRepos: number;
    minSeverity: Severity;
    requestDelaySecs: number;
}

export interface InputProblem {
    field: string;
    message: string;
}

// Blank entries (e.g. an empty row left in a Console string list) are ignored, so an empty field means "not set".
const asArray = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : typeof v === 'string' && v.trim() ? [v] : []);

/** Reduce a URL or host to a bare registrable host, lower-cased, no scheme/path/port. Returns null if unusable. */
export function normalizeDomain(raw: string): string | null {
    let s = raw.trim().toLowerCase();
    if (!s) return null;
    if (!/^https?:\/\//.test(s)) s = `https://${s}`;
    try {
        const u = new URL(s);
        return u.hostname || null;
    } catch {
        return null;
    }
}

const GH_ORG = /^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/i;

export function parseInput(raw: Record<string, unknown>): { input: Input; problems: InputProblem[] } {
    const problems: InputProblem[] = [];

    const domains: string[] = [];
    for (const d of [...asArray(raw.domains), ...asArray(raw.domain)]) {
        const n = normalizeDomain(d);
        if (!n) problems.push({ field: 'domains', message: `"${d}" is not a valid domain` });
        else if (unsafeUrlReason(new URL(`https://${n}`))) problems.push({ field: 'domains', message: `"${d}" is not a public address` });
        else if (!domains.includes(n)) domains.push(n);
    }

    const githubOrgs: string[] = [];
    for (const g of [...asArray(raw.githubOrgs), ...asArray(raw.githubOrg)]) {
        const org = g.trim().replace(/^@/, '').replace(/^https?:\/\/github\.com\//i, '').split('/')[0];
        if (!GH_ORG.test(org)) problems.push({ field: 'githubOrgs', message: `"${g}" is not a valid GitHub org/user name` });
        else if (!githubOrgs.includes(org)) githubOrgs.push(org);
    }

    if (domains.length > LIMITS.maxDomains) problems.push({ field: 'domains', message: `at most ${LIMITS.maxDomains} domains` });

    const checksRaw = asArray(raw.checks);
    const checks = (checksRaw.length ? checksRaw.filter((c): c is Category => (CATEGORIES as readonly string[]).includes(c)) : [...CATEGORIES]) as Category[];

    const authorizedToScan = raw.authorizedToScan === true;
    if (!authorizedToScan) problems.push({ field: 'authorizedToScan', message: 'You must confirm you own or are authorized to scan the target(s). Set authorizedToScan to true.' });
    if (!domains.length && !githubOrgs.length) problems.push({ field: 'domains', message: 'Provide at least one domain or GitHub org to scan' });

    const token = typeof raw.githubToken === 'string' && raw.githubToken.trim() ? raw.githubToken.trim() : null;
    const num = (v: unknown, def: number, min: number, max: number) => {
        const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN;
        return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
    };
    const minSeverity = (SEVERITIES as readonly string[]).includes(raw.minSeverity as string) ? (raw.minSeverity as Severity) : 'info';

    return {
        input: {
            domains,
            githubOrgs,
            githubToken: token,
            authorizedToScan,
            checks,
            includeForks: raw.includeForks === true,
            includeArchived: raw.includeArchived === true,
            maxRepos: num(raw.maxRepos, 50, 1, LIMITS.maxRepos),
            minSeverity,
            requestDelaySecs: num(raw.requestDelaySecs, 1.5, 1, 30),
        },
        problems,
    };
}

/**
 * What to do before scanning. Missing authorization is a clean, uncharged stop (the run still
 * succeeds with an explanatory error row, so a default/QA run without the checkbox never scans
 * anything). No target at all is an invalid input and fails the run.
 */
export function gate(problems: InputProblem[], input: Pick<Input, 'domains' | 'githubOrgs'>): 'not_authorized' | 'invalid_input' | 'ok' {
    if (problems.some((p) => p.field === 'authorizedToScan')) return 'not_authorized';
    if (!input.domains.length && !input.githubOrgs.length) return 'invalid_input';
    return 'ok';
}
