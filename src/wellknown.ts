import type { Fetcher } from './http.js';
import { HttpError } from './http.js';
import type { Finding, Severity } from './types.js';
import { LIMITS } from './types.js';

export interface WellKnownPath {
    path: string;
    desc: string;
    severity: Severity;
    // a response is "exposed" only if it is 2xx AND its body matches this signature (avoids false positives on soft-404 pages)
    signature: RegExp;
    recommendation: string;
}

/**
 * A short, fixed list of well-known sensitive paths. Each is requested at most once (no brute forcing, no fuzzing).
 * This whole list is documented in the README so operators know exactly what is requested.
 */
export const PATHS: WellKnownPath[] = [
    { path: '/.env', desc: 'Environment file', severity: 'critical', signature: /^\s*[A-Z0-9_]+\s*=|\bAPP_KEY\b|\bDB_PASSWORD\b|\bSECRET\b/m, recommendation: 'Remove .env from the web root and block dot-files at the server; rotate any exposed secrets.' },
    { path: '/.git/config', desc: 'Exposed .git repository', severity: 'high', signature: /\[core\]|\[remote |repositoryformatversion/, recommendation: 'Do not deploy the .git directory; block /.git/ at the web server.' },
    { path: '/.git/HEAD', desc: 'Exposed .git repository', severity: 'high', signature: /^ref:\s+refs\//, recommendation: 'Block /.git/ at the web server and redeploy from a clean build artifact.' },
    { path: '/config.json', desc: 'Application config file', severity: 'medium', signature: /\{[\s\S]*(?:api[_-]?key|secret|password|token)[\s\S]*\}/i, recommendation: 'Do not serve config files publicly; keep secrets server-side.' },
    { path: '/wp-config.php.bak', desc: 'WordPress config backup', severity: 'critical', signature: /DB_PASSWORD|DB_NAME|wp-config/i, recommendation: 'Remove backup files from the web root.' },
    { path: '/.env.backup', desc: 'Environment file backup', severity: 'critical', signature: /^\s*[A-Z0-9_]+\s*=/m, recommendation: 'Remove backup env files and rotate secrets.' },
    { path: '/backup.zip', desc: 'Site backup archive', severity: 'high', signature: new RegExp(`^PK${String.fromCharCode(3, 4)}`), recommendation: 'Remove downloadable backup archives from the web root.' },
    { path: '/backup.sql', desc: 'Database dump', severity: 'critical', signature: /(?:CREATE TABLE|INSERT INTO|DROP TABLE)/i, recommendation: 'Remove database dumps from the web root; rotate credentials if leaked.' },
    { path: '/.DS_Store', desc: 'macOS directory index file', severity: 'low', signature: /Bud1/, recommendation: 'Remove .DS_Store files; they can reveal file names.' },
    { path: '/phpinfo.php', desc: 'phpinfo() page', severity: 'medium', signature: /phpinfo\(\)|PHP Version/i, recommendation: 'Remove phpinfo pages; they leak environment details.' },
    { path: '/server-status', desc: 'Apache server-status', severity: 'medium', signature: /Apache Server Status|Server Version/i, recommendation: 'Restrict mod_status to localhost.' },
    { path: '/.well-known/openapi.json', desc: 'OpenAPI/Swagger spec', severity: 'low', signature: /"openapi"\s*:|"swagger"\s*:/, recommendation: 'Confirm you intend to expose the full API spec publicly.' },
    { path: '/swagger.json', desc: 'OpenAPI/Swagger spec', severity: 'low', signature: /"openapi"\s*:|"swagger"\s*:/, recommendation: 'Confirm you intend to expose the full API spec publicly.' },
    { path: '/openapi.json', desc: 'OpenAPI/Swagger spec', severity: 'low', signature: /"openapi"\s*:|"swagger"\s*:/, recommendation: 'Confirm you intend to expose the full API spec publicly.' },
    { path: '/api-docs', desc: 'Swagger UI', severity: 'info', signature: /swagger-ui|Swagger UI/i, recommendation: 'Confirm public API documentation is intended.' },
];

// JS source maps are checked against a page's referenced bundles instead of guessed paths; handled in pii/site scan.

export interface WellKnownResult {
    findings: Finding[];
    requested: number;
    skipped: { path: string; reason: string }[];
}

/** Request each path at most once. robots.txt is still honoured; disallowed paths are skipped and reported. */
export async function checkWellKnown(f: Fetcher, origin: string): Promise<WellKnownResult> {
    const findings: Finding[] = [];
    const skipped: { path: string; reason: string }[] = [];
    let requested = 0;
    for (const p of PATHS.slice(0, LIMITS.maxWellKnownPaths)) {
        const url = `${origin}${p.path}`;
        try {
            const res = await f.get(url, { accept: '*/*', maxBytes: 2_000_000, maxHops: 2 });
            requested += 1;
            if (res.status >= 200 && res.status < 300 && p.signature.test(res.body)) {
                findings.push({
                    category: 'exposed_files',
                    kind: 'exposed_file',
                    severity: p.severity,
                    title: `${p.desc} is publicly accessible`,
                    detail: `${url} returned HTTP ${res.status} with content matching a ${p.desc.toLowerCase()}.`,
                    location: url,
                    evidence: `HTTP ${res.status}, ${res.bytes} bytes, matched ${p.desc.toLowerCase()} signature`,
                    recommendation: p.recommendation,
                    confidence: 'likely_valid',
                });
            }
        } catch (e) {
            const code = e instanceof HttpError ? e.code : 'ERROR';
            if (code === 'ROBOTS_DISALLOWED' || code === 'ROBOTS_UNAVAILABLE' || code === 'CRAWL_DELAY_TOO_LONG' || code === 'HOST_BLOCKED') {
                skipped.push({ path: p.path, reason: code });
                if (code === 'HOST_BLOCKED') break;
            }
            // other errors (404, connection reset) simply mean "not exposed"; not reported
        }
    }
    return { findings, requested, skipped };
}
