import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { analyzeAiPolicy } from '../src/aicrawlers.js';
import { fetchRaw, fetchTree, listPublicRepos, pickFiles, type Repo } from '../src/github.js';
import { scanRepo } from '../src/scan.js';
import { gate, parseInput, normalizeDomain } from '../src/input.js';
import { redact, scanText, shannon } from '../src/secrets.js';
import { checkEmailAuth } from '../src/emailauth.js';
import { score } from '../src/score.js';
import { checkWellKnown, PATHS } from '../src/wellknown.js';
import { checkSecurityHeaders, checkSecurityTxt, findContactData } from '../src/web.js';
import { fakeWeb, fx } from './helpers.js';

describe('secret detection and masking', () => {
    it('finds planted secrets and never emits the full value', () => {
        const text = fx('planted.env');
        const hits = scanText(text, '.env');
        const ids = hits.map((h) => h.rule.id);
        expect(ids).toContain('aws-access-key-id');
        expect(ids).toContain('aws-secret-access-key');
        expect(ids).toContain('github-pat');
        expect(ids).toContain('stripe-secret');
        expect(ids).toContain('postgres-url');
        // no finding leaks the raw secret
        for (const h of hits) {
            expect(redact(h.secret).includes(h.secret)).toBe(false);
            expect(redact(h.secret)).toMatch(/\*/);
        }
    });
    it('marks placeholders and test keys as likely_test, real-looking ones as likely_valid', () => {
        const hits = scanText(fx('planted.env'), '.env');
        const stripeLive = hits.find((h) => h.rule.id === 'stripe-secret');
        const stripeTest = hits.find((h) => h.rule.id === 'stripe-test');
        const ghp = hits.find((h) => h.rule.id === 'github-pat');
        expect(stripeLive?.confidence).toBe('likely_valid');
        expect(stripeTest?.confidence).toBe('likely_test');
        expect(ghp?.confidence).toBe('likely_valid');
    });
    it('treats secrets in test/sample files as low confidence', () => {
        const hits = scanText(fx('config.sample.json'), 'config.sample.json');
        for (const h of hits) expect(h.confidence).toBe('likely_test');
    });
    it('redact keeps only ends and reports length', () => {
        expect(redact('AKIAIOSFODNN7EXAMPLE')).toBe('AK********LE (len 20)');
        expect(shannon('aaaa')).toBe(0);
        expect(shannon('abcd')).toBeGreaterThan(1.9);
    });
});

describe('AI crawler policy', () => {
    it('flags default-allow for training crawlers and detects blocks', () => {
        const open = analyzeAiPolicy('https://x.test', fx('robots_ai_open.txt'), false, false, fx('home.html'));
        const openGpt = open.summary.bots.find((b) => b.ua === 'GPTBot');
        expect(openGpt?.allowed).toBe(true);
        const blocked = analyzeAiPolicy('https://x.test', fx('robots_ai_blocked.txt'), false, false, fx('home.html'));
        expect(blocked.summary.bots.find((b) => b.ua === 'GPTBot')?.allowed).toBe(false);
        expect(blocked.summary.bots.find((b) => b.ua === 'CCBot')?.allowed).toBe(false);
    });
    it('detects a noai meta tag', () => {
        const pol = analyzeAiPolicy('https://x.test', fx('robots_ai_open.txt'), false, false, fx('home_noai.html'));
        expect(pol.summary.tdm_noai_meta).toBe(true);
    });
});

describe('web checks', () => {
    it('reports missing security headers and present ones', () => {
        const f = checkSecurityHeaders('https://x.test', { 'content-type': 'text/html' });
        expect(f).toHaveLength(1);
        expect((f[0].meta as { missing: string[] }).missing).toContain('strict-transport-security');
        const ok = checkSecurityHeaders('https://x.test', { 'strict-transport-security': 'max-age=1', 'content-security-policy': "default-src 'self'", 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer' });
        expect(ok).toHaveLength(0);
    });
    it('finds emails and phone numbers, masking them', () => {
        const f = findContactData('https://x.test', fx('home.html'));
        const emails = f.find((x) => x.kind === 'emails_on_page');
        expect(emails).toBeTruthy();
        expect((emails!.meta as { personal_like: number }).personal_like).toBeGreaterThanOrEqual(1);
        expect(emails!.evidence).not.toContain('jane.doe@example.com');
    });
    it('ignores numbers in inline SVG, attributes and comments, and addresses in code samples', () => {
        const f = findContactData('https://acme.test', fx('home_svg_code.html'));
        expect(f.find((x) => x.kind === 'phones_on_page')).toBeUndefined();
        const emails = f.find((x) => x.kind === 'emails_on_page');
        expect(emails).toBeTruthy();
        expect(emails!.meta).toEqual({ email_count: 1, personal_like: 0 });
        expect(emails!.severity).toBe('info');
        expect(emails!.evidence).toBe('i***o@acme.test');
    });
    it('still counts a mailto: address that is only in an href', () => {
        const emails = findContactData('https://acme.test', fx('home_mailto_only.html')).find((x) => x.kind === 'emails_on_page');
        expect(emails).toBeTruthy();
        expect(emails!.meta).toEqual({ email_count: 1, personal_like: 1 });
        expect(emails!.evidence).not.toContain('jane.doe@acme.test');
    });
    it('still finds a phone number in visible text split across inline tags', () => {
        const phones = findContactData('https://acme.test', '<p>Call <b>+1 415 555 0132</b> today</p>').find((x) => x.kind === 'phones_on_page');
        expect(phones).toBeTruthy();
        expect((phones!.meta as { phone_count: number }).phone_count).toBe(1);
    });
    it('reports a missing security.txt', () => {
        expect(checkSecurityTxt('https://x.test', false)).toHaveLength(1);
        expect(checkSecurityTxt('https://x.test', true)).toHaveLength(0);
    });
});

describe('well-known file checks (through the real fetcher)', () => {
    it('requests each path once and reports only signature matches', async () => {
        const origin = 'https://acme.test';
        const routes: Record<string, string> = { 'https://acme.test/robots.txt': 'User-agent: *\nAllow: /' };
        routes[`${origin}/.env`] = fx('env_exposed.txt');
        routes[`${origin}/openapi.json`] = fx('openapi.json');
        const w = fakeWeb(routes);
        const res = await checkWellKnown(w.fetcher, origin);
        const kinds = res.findings.map((x) => `${x.severity}:${x.kind}`);
        expect(res.findings.some((x) => x.title.includes('Environment file'))).toBe(true);
        expect(res.findings.some((x) => x.title.includes('OpenAPI'))).toBe(true);
        expect(kinds.every((k) => k.endsWith('exposed_file'))).toBe(true);
        // each configured path requested at most once
        const reqCounts = new Map<string, number>();
        for (const h of w.hits) reqCounts.set(h.url, (reqCounts.get(h.url) ?? 0) + 1);
        for (const [, n] of reqCounts) expect(n).toBeLessThanOrEqual(1);
    });
    it('skips (not fails) a path disallowed by robots.txt', async () => {
        const origin = 'https://acme.test';
        const w = fakeWeb({ 'https://acme.test/robots.txt': 'User-agent: *\nDisallow: /.env', [`${origin}/.env`]: fx('env_exposed.txt') });
        const res = await checkWellKnown(w.fetcher, origin);
        expect(res.skipped.some((s) => s.path === '/.env')).toBe(true);
        expect(res.findings.some((x) => x.location.endsWith('/.env'))).toBe(false);
    });
});

describe('GitHub scanning (fake API)', () => {
    const repo: Repo = { name: 'app', full_name: 'acme/app', default_branch: 'main', fork: false, archived: false, html_url: 'https://github.com/acme/app', pushed_at: null };
    it('lists public non-fork repos and paginates', async () => {
        const page1 = JSON.stringify([{ name: 'a', full_name: 'acme/a', default_branch: 'main', fork: false, archived: false, html_url: 'u', pushed_at: null }, { name: 'f', full_name: 'acme/f', default_branch: 'main', fork: true, archived: false, html_url: 'u', pushed_at: null }]);
        const w = fakeWeb({
            'https://api.github.com/robots.txt': { status: 404, body: '', headers: {} },
            'https://api.github.com/orgs/acme/repos?per_page=100&type=public&sort=pushed': { status: 200, body: page1, headers: { 'content-type': 'application/json', link: '<https://api.github.com/orgs/acme/repos?page=2>; rel="next"' } },
            'https://api.github.com/orgs/acme/repos?page=2': { status: 200, body: '[]', headers: { 'content-type': 'application/json' } },
        });
        const repos = await listPublicRepos(w.fetcher, 'acme', {});
        expect(repos.map((r) => r.name)).toEqual(['a']);
    });
    it('picks candidate files and scans raw contents for secrets', async () => {
        const tree = JSON.stringify({ tree: [{ path: '.env', type: 'blob', size: 100 }, { path: 'src/app.js', type: 'blob', size: 50 }, { path: 'node_modules/x/.env', type: 'blob', size: 10 }, { path: 'img.png', type: 'blob', size: 9 }] });
        const w = fakeWeb({
            'https://api.github.com/robots.txt': { status: 404, body: '', headers: {} },
            'https://raw.githubusercontent.com/robots.txt': { status: 404, body: '', headers: {} },
            'https://api.github.com/repos/acme/app/git/trees/main?recursive=1': { status: 200, body: tree, headers: { 'content-type': 'application/json' } },
            'https://raw.githubusercontent.com/acme/app/main/.env': fx('planted.env'),
            'https://raw.githubusercontent.com/acme/app/main/src/app.js': 'const x = 1;',
        });
        const picked = pickFiles(JSON.parse(tree).tree);
        expect(picked.map((p) => p.path)).toContain('.env');
        expect(picked.map((p) => p.path)).not.toContain('node_modules/x/.env');
        expect(picked.map((p) => p.path)).not.toContain('img.png');
        const t = await fetchTree(w.fetcher, repo, null);
        expect(t.length).toBe(4);
        const body = await fetchRaw(w.fetcher, repo, '.env');
        expect(scanText(body!, '.env').length).toBeGreaterThan(3);
    });
});

describe('per-repo secret dedup', () => {
    it('collapses the same secret value repeated across a repo into one finding with a count', async () => {
        const dupRepo: Repo = { name: 'dup', full_name: 'acme/dup', default_branch: 'main', fork: false, archived: false, html_url: 'u', pushed_at: null };
        const key = 'AKIAIOSFODNN7EXAMPLE';
        const tree = JSON.stringify({ tree: [{ path: '.env', type: 'blob', size: 60 }, { path: 'config.json', type: 'blob', size: 60 }, { path: 'README.md', type: 'blob', size: 60 }] });
        const file = `AWS_ACCESS_KEY_ID=${key}\n`;
        const w = fakeWeb({
            'https://api.github.com/robots.txt': { status: 404, body: '', headers: {} },
            'https://raw.githubusercontent.com/robots.txt': { status: 404, body: '', headers: {} },
            'https://api.github.com/repos/acme/dup/git/trees/main?recursive=1': { status: 200, body: tree, headers: { 'content-type': 'application/json' } },
            'https://raw.githubusercontent.com/acme/dup/main/.env': file,
            'https://raw.githubusercontent.com/acme/dup/main/config.json': file,
            'https://raw.githubusercontent.com/acme/dup/main/README.md': file,
        });
        const res = await scanRepo(w.fetcher, dupRepo, null);
        const aws = res.findings.filter((x) => x.kind === 'aws-access-key-id');
        expect(aws.length).toBe(1);
        expect((aws[0].meta as { occurrences: number }).occurrences).toBe(3);
        expect(aws[0].detail).toContain('appears 3 times');
        expect(aws[0].detail).not.toContain(key);
    });
});

describe('scoring and input', () => {
    it('scores down from 100 and weights test findings less', () => {
        const high = score([{ category: 'secrets', kind: 'x', severity: 'critical', title: '', detail: '', location: '', recommendation: '' }]);
        const test = score([{ category: 'secrets', kind: 'x', severity: 'critical', title: '', detail: '', location: '', recommendation: '', confidence: 'likely_test' }]);
        expect(high.score).toBeLessThan(test.score);
        expect(score([]).score).toBe(100);
        expect(score([]).grade).toBe('A');
    });
    it('requires the authorization checkbox and at least one target', () => {
        expect(parseInput({ githubOrgs: ['acme'] }).problems.some((p) => p.field === 'authorizedToScan')).toBe(true);
        expect(parseInput({ authorizedToScan: true }).problems.some((p) => p.field === 'domains')).toBe(true);
        const ok = parseInput({ authorizedToScan: true, domains: ['Example.com/'], githubOrgs: ['@acme'] });
        expect(ok.problems).toEqual([]);
        expect(ok.input.domains).toEqual(['example.com']);
        expect(ok.input.githubOrgs).toEqual(['acme']);
    });
    it('stops cleanly without authorization, fails without a target, scans otherwise', () => {
        const noAuth = parseInput({ domains: ['example.com'] });
        expect(gate(noAuth.problems, noAuth.input)).toBe('not_authorized');
        const falseAuth = parseInput({ authorizedToScan: false, domains: ['example.com'], githubOrgs: ['acme'] });
        expect(gate(falseAuth.problems, falseAuth.input)).toBe('not_authorized');
        const noTarget = parseInput({ authorizedToScan: true });
        expect(gate(noTarget.problems, noTarget.input)).toBe('invalid_input');
        const ok = parseInput({ authorizedToScan: true, domains: ['example.com'] });
        expect(gate(ok.problems, ok.input)).toBe('ok');
    });
    it('normalizes domains and rejects private targets', () => {
        expect(normalizeDomain('https://Foo.COM/path')).toBe('foo.com');
        expect(parseInput({ authorizedToScan: true, domains: ['localhost', '10.0.0.1'] }).problems.length).toBeGreaterThan(0);
    });
    it('schema defaults/prefill are neutral: example.com only, no GitHub org, so no GitHub scan by default', () => {
        const schema = JSON.parse(readFileSync(new URL('../.actor/input_schema.json', import.meta.url), 'utf8'));
        const props = schema.properties as Record<string, { default?: unknown; prefill?: unknown }>;
        expect(JSON.stringify(Object.values(props).map((p) => [p.default, p.prefill]))).not.toMatch(/fairquery/i);
        expect(props.domains.prefill).toEqual(['https://example.com']);
        expect(props.githubOrgs.prefill).toBeUndefined();
        expect(props.githubOrgs.default).toBeUndefined();
        // Console-style input: every default plus every prefill.
        const consoleInput: Record<string, unknown> = {};
        for (const [k, p] of Object.entries(props)) {
            if (p.default !== undefined) consoleInput[k] = p.default;
            if (p.prefill !== undefined) consoleInput[k] = p.prefill;
        }
        const asIs = parseInput(consoleInput);
        expect(gate(asIs.problems, asIs.input)).toBe('not_authorized');
        for (const raw of [{ ...consoleInput, authorizedToScan: true }, { ...consoleInput, authorizedToScan: true, githubOrgs: [] }, { ...consoleInput, authorizedToScan: true, githubOrgs: [''] }]) {
            const r = parseInput(raw);
            expect(r.problems).toEqual([]);
            expect(gate(r.problems, r.input)).toBe('ok');
            expect(r.input.domains).toEqual(['example.com']);
            expect(r.input.githubOrgs).toEqual([]);
        }
    });
    it('every well-known path has a signature and a recommendation', () => {
        for (const p of PATHS) {
            expect(p.signature).toBeInstanceOf(RegExp);
            expect(p.recommendation.length).toBeGreaterThan(10);
        }
    });
});

describe('email auth (SPF/DMARC)', () => {
    const err = (code: string) => Object.assign(new Error(code), { code });
    it('reports missing records only when DNS says there are none', async () => {
        const none = await checkEmailAuth('example.com', async () => {
            throw err('ENODATA');
        });
        expect(none.findings.map((f) => f.kind).sort()).toEqual(['dmarc_missing', 'spf_missing']);
    });
    it('treats a failed lookup as an error, not as a missing record', async () => {
        await expect(
            checkEmailAuth('example.com', async () => {
                throw err('ETIMEOUT');
            }),
        ).rejects.toThrow(/ETIMEOUT/);
    });
    it('reads split TXT strings and flags soft SPF / p=none DMARC', async () => {
        const res = await checkEmailAuth('example.com', async (name) =>
            name.startsWith('_dmarc.') ? [['v=DMARC1; p=none; rua=mailto:d@example.com']] : [['v=spf1 include:_spf.example.net ', '~all']],
        );
        expect(res.spf).toBe('v=spf1 include:_spf.example.net ~all');
        expect(res.findings.map((f) => f.kind).sort()).toEqual(['dmarc_none', 'spf_soft']);
    });
});
