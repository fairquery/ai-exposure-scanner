import type { Fetcher } from './http.js';
import { HttpError } from './http.js';
import { redact, scanText, type SecretHit } from './secrets.js';
import type { Finding } from './types.js';
import { GITHUB_API, LIMITS } from './types.js';

export interface Repo {
    name: string;
    full_name: string;
    default_branch: string;
    fork: boolean;
    archived: boolean;
    html_url: string;
    pushed_at: string | null;
}

interface GhOptions {
    token?: string | null;
    includeForks?: boolean;
    includeArchived?: boolean;
    maxRepos?: number;
}

const authHeaders = (token?: string | null): Record<string, string> => ({
    'x-github-api-version': '2022-11-28',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
});

async function ghJson<T>(f: Fetcher, url: string, token?: string | null): Promise<{ data: T; link: string | null }> {
    const res = await f.get(url, { accept: 'application/vnd.github+json', headers: authHeaders(token), maxBytes: LIMITS.maxJsonBytes, maxHops: 1 });
    if (res.status === 403 && /rate limit|secondary rate/i.test(res.body)) throw new HttpError('GitHub API rate limit reached', 'HOST_BLOCKED', false, 403);
    if (res.status === 404) throw new HttpError(`GitHub resource not found: ${url}`, 'NOT_FOUND', false, 404);
    if (res.status >= 400) throw new HttpError(`GitHub API HTTP ${res.status} for ${url}`, 'HTTP_ERROR', res.status >= 500, res.status);
    return { data: JSON.parse(res.body) as T, link: res.headers.link ?? null };
}

const nextLink = (link: string | null): string | null => {
    if (!link) return null;
    const m = /<([^>]+)>;\s*rel="next"/.exec(link);
    return m ? m[1] : null;
};

/** List an org's (or user's) public, non-fork repositories. GitHub treats orgs and users separately. */
export async function listPublicRepos(f: Fetcher, org: string, o: GhOptions = {}): Promise<Repo[]> {
    const out: Repo[] = [];
    const bases = [`${GITHUB_API}/orgs/${encodeURIComponent(org)}/repos?per_page=100&type=public&sort=pushed`, `${GITHUB_API}/users/${encodeURIComponent(org)}/repos?per_page=100&type=owner&sort=pushed`];
    let lastErr: unknown = null;
    for (const base of bases) {
        try {
            let url: string | null = base;
            while (url && out.length < (o.maxRepos ?? LIMITS.maxRepos)) {
                const { data, link } = await ghJson<Repo[]>(f, url, o.token);
                for (const r of data) {
                    if (r.fork && !o.includeForks) continue;
                    if (r.archived && !o.includeArchived) continue;
                    out.push(r);
                }
                url = nextLink(link);
            }
            return out.slice(0, o.maxRepos ?? LIMITS.maxRepos);
        } catch (e) {
            lastErr = e;
            if (e instanceof HttpError && e.code === 'HOST_BLOCKED') throw e;
        }
    }
    throw lastErr instanceof Error ? lastErr : new Error('could not list repositories');
}

interface TreeEntry {
    path: string;
    type: string;
    size?: number;
}

// Files worth scanning for committed secrets: config, env, key material, CI, infra, source.
const CANDIDATE = /(?:^|\/)(?:\.env(?:\.[\w.-]+)?|\.npmrc|\.pypirc|\.netrc|\.dockercfg|credentials|config\.(?:json|ya?ml|js|ts|php|rb|py)|settings\.(?:py|json)|application\.(?:properties|ya?ml)|secrets?\.(?:json|ya?ml|env)|docker-compose\.ya?ml|terraform\.tfvars|id_rsa|id_dsa|id_ed25519|.*\.(?:pem|pfx|p12|key|keystore|ppk))$/i;
const CANDIDATE_EXT = /\.(?:env|json|ya?ml|ini|cfg|conf|properties|tfvars|sh|bash|zsh|py|rb|php|js|ts|java|go|rs|tf|xml|txt|md|sql)$/i;
const SKIP_DIR = /(?:^|\/)(?:node_modules|vendor|dist|build|\.git|\.next|coverage|__pycache__)\//i;

export async function fetchTree(f: Fetcher, repo: Repo, token?: string | null): Promise<TreeEntry[]> {
    const url = `${GITHUB_API}/repos/${repo.full_name}/git/trees/${encodeURIComponent(repo.default_branch)}?recursive=1`;
    const { data } = await ghJson<{ tree?: TreeEntry[]; truncated?: boolean }>(f, url, token);
    return data.tree ?? [];
}

/** Pick the files most likely to hold secrets, newest config first, capped. Raw contents are fetched off the API. */
export function pickFiles(tree: TreeEntry[], max = LIMITS.maxRepoFiles): TreeEntry[] {
    const files = tree.filter((t) => t.type === 'blob' && !SKIP_DIR.test(t.path) && (t.size ?? 0) <= LIMITS.maxFileBytes);
    const strong = files.filter((t) => CANDIDATE.test(t.path));
    const weak = files.filter((t) => !CANDIDATE.test(t.path) && CANDIDATE_EXT.test(t.path) && (t.size ?? 0) <= 200_000);
    return [...strong, ...weak].slice(0, max);
}

export async function fetchRaw(f: Fetcher, repo: Repo, path: string): Promise<string | null> {
    const url = `https://raw.githubusercontent.com/${repo.full_name}/${encodeURIComponent(repo.default_branch)}/${path.split('/').map(encodeURIComponent).join('/')}`;
    try {
        const res = await f.get(url, { accept: 'text/plain,*/*', maxBytes: LIMITS.maxFileBytes, maxHops: 1 });
        if (res.status >= 400) return null;
        return res.body;
    } catch {
        return null;
    }
}

export const hitToFinding = (repo: Repo, path: string, hit: SecretHit): Finding => ({
    category: 'secrets',
    kind: hit.rule.id,
    severity: hit.confidence === 'likely_test' ? 'low' : hit.rule.severity,
    title: `${hit.rule.desc} in public repo ${repo.full_name}`,
    detail: `A string matching ${hit.rule.desc} is committed at ${path}:${hit.lineNumber}. ${hit.confidence === 'likely_valid' ? 'It looks like a live value.' : hit.confidence === 'likely_test' ? 'It looks like a test/placeholder value.' : 'Validity is unclear.'} The value is shown redacted only.`,
    location: `${repo.html_url}/blob/${repo.default_branch}/${path}#L${hit.lineNumber}`,
    evidence: `${hit.rule.id}: ${redact(hit.secret)}`,
    recommendation: 'Revoke/rotate the credential if real, remove it from the code, purge it from git history (e.g. git filter-repo), and load secrets from environment variables or a secrets manager instead.',
    confidence: hit.confidence,
    meta: { repo: repo.full_name, path, line: hit.lineNumber },
});

export { scanText };
