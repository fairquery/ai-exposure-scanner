import type { Fetcher } from './http.js';
import { HttpError } from './http.js';
import type { Finding, Severity } from './types.js';
import { LIMITS } from './types.js';

// Conservative, format-anchored matchers for public contact data visible on a page.
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_RE = /(?<![\w.])\+?\d[\d\s().-]{7,16}\d(?![\w.])/g;
const ROLE_EMAIL = /^(?:info|sales|support|contact|hello|admin|billing|careers|jobs|press|security|abuse|privacy|legal|noreply|no-reply)@/i;

export interface SecurityHeaderCheck {
    header: string;
    severity: Severity;
    present: (h: Record<string, string>) => boolean;
    recommendation: string;
}

export const SECURITY_HEADERS: SecurityHeaderCheck[] = [
    { header: 'strict-transport-security', severity: 'medium', present: (h) => !!h['strict-transport-security'], recommendation: 'Add HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains.' },
    { header: 'content-security-policy', severity: 'medium', present: (h) => !!h['content-security-policy'], recommendation: 'Add a Content-Security-Policy to limit script/style sources.' },
    { header: 'x-content-type-options', severity: 'low', present: (h) => (h['x-content-type-options'] ?? '').toLowerCase() === 'nosniff', recommendation: 'Add X-Content-Type-Options: nosniff.' },
    { header: 'x-frame-options', severity: 'low', present: (h) => !!h['x-frame-options'] || /frame-ancestors/i.test(h['content-security-policy'] ?? ''), recommendation: 'Add X-Frame-Options: DENY or a CSP frame-ancestors directive to prevent clickjacking.' },
    { header: 'referrer-policy', severity: 'info', present: (h) => !!h['referrer-policy'], recommendation: 'Add a Referrer-Policy (e.g. strict-origin-when-cross-origin).' },
];

export function checkSecurityHeaders(url: string, headers: Record<string, string>): Finding[] {
    const missing = SECURITY_HEADERS.filter((c) => !c.present(headers));
    if (!missing.length) return [];
    return [{
        category: 'headers',
        kind: 'missing_security_headers',
        severity: missing.some((m) => m.severity === 'medium') ? 'medium' : 'low',
        title: `${missing.length} security header(s) missing`,
        detail: `The homepage response is missing: ${missing.map((m) => m.header).join(', ')}.`,
        location: url,
        recommendation: missing.map((m) => m.recommendation).join(' '),
        meta: { missing: missing.map((m) => m.header), present: SECURITY_HEADERS.filter((c) => c.present(headers)).map((c) => c.header) },
    }];
}

/**
 * Visible page text for contact-data matching. Drops markup that is never contact data: scripts, styles,
 * comments, inline SVG (path coordinates look like phone numbers), and code samples (<pre>/<code> often hold
 * example addresses). Then removes every remaining tag with its attributes, so numbers in attributes
 * (viewBox, data-*, srcset) are not matched either.
 */
export function visibleText(html: string): string {
    return html
        .replace(/<!--[\s\S]*?-->/g, ' ')
        .replace(/<(script|style|svg|pre|code|template|textarea)\b[\s\S]*?<\/\1\s*>/gi, ' ')
        .replace(/<[^>]*>/g, ' ');
}

/** mailto: targets are published addresses even though they sit in an attribute. */
function mailtoAddresses(html: string): string[] {
    return [...html.matchAll(/href\s*=\s*["']?mailto:([^"'?\s>]+)/gi)].map((m) => decodeURIComponent(m[1]));
}

export function findContactData(url: string, html: string): Finding[] {
    const text = visibleText(html);
    const candidates = [...(text.match(EMAIL_RE) ?? []), ...mailtoAddresses(html).filter((e) => new RegExp(`^${EMAIL_RE.source}$`).test(e))];
    const emails = [...new Set(candidates.map((e) => e.toLowerCase()).filter((e) => !/\.(png|jpg|jpeg|gif|svg|webp|css|js)$/i.test(e)))].slice(0, 100);
    const phones = [...new Set((text.match(PHONE_RE) ?? []).map((p) => p.trim()))].filter((p) => p.replace(/\D/g, '').length >= 9).slice(0, 100);
    const personal = emails.filter((e) => !ROLE_EMAIL.test(e));
    const findings: Finding[] = [];
    if (emails.length) {
        findings.push({
            category: 'data_exposure',
            kind: 'emails_on_page',
            severity: personal.length ? 'low' : 'info',
            title: `${emails.length} email address(es) exposed on the homepage`,
            detail: `${emails.length} email(s) are in the page text${personal.length ? `, including ${personal.length} that look personal (not role-based)` : ' (all look role-based)'}. Public emails are easily harvested by scrapers and AI crawlers for spam/phishing.`,
            location: url,
            evidence: emails.slice(0, 5).map((e) => e.replace(/^(.).*(.@)/, '$1***$2')).join(', '),
            recommendation: 'Use contact forms or role-based addresses where possible; obfuscate or avoid publishing personal emails in page source.',
            meta: { email_count: emails.length, personal_like: personal.length },
        });
    }
    if (phones.length) {
        findings.push({
            category: 'data_exposure',
            kind: 'phones_on_page',
            severity: 'info',
            title: `${phones.length} phone number(s) on the homepage`,
            detail: `${phones.length} phone-number-like string(s) are in the page text.`,
            location: url,
            evidence: phones.slice(0, 3).map((p) => `${p.slice(0, 3)}***`).join(', '),
            recommendation: 'Confirm you intend to publish these numbers; they can be harvested.',
            meta: { phone_count: phones.length },
        });
    }
    return findings;
}

/** Look for JS source maps referenced by the homepage's own bundles (no guessing of paths). */
export async function checkSourceMaps(f: Fetcher, baseUrl: string, html: string): Promise<Finding[]> {
    const scripts = [...html.matchAll(/<script[^>]+src=["']([^"']+\.js)(?:\?[^"']*)?["']/gi)].map((m) => m[1]).slice(0, 8);
    for (const src of scripts) {
        let abs: string;
        try {
            abs = new URL(src, baseUrl).toString();
        } catch {
            continue;
        }
        try {
            const res = await f.get(`${abs}.map`, { accept: '*/*', maxBytes: LIMITS.maxHtmlBytes, maxHops: 1 });
            if (res.status >= 200 && res.status < 300 && /"version"\s*:\s*3|"sources"\s*:\s*\[|"mappings"\s*:/.test(res.body)) {
                return [{
                    category: 'exposed_files',
                    kind: 'source_map_exposed',
                    severity: 'low',
                    title: 'JavaScript source map is publicly accessible',
                    detail: `${abs}.map is served publicly. Source maps can reveal your original source code, comments and sometimes secrets.`,
                    location: `${abs}.map`,
                    recommendation: 'Do not deploy .map files to production, or restrict access to them.',
                    confidence: 'likely_valid',
                }];
            }
        } catch {
            /* not exposed */
        }
    }
    return [];
}

export async function fetchText(f: Fetcher, url: string): Promise<{ ok: boolean; status: number; body: string; headers: Record<string, string> } | null> {
    try {
        const res = await f.get(url, { accept: '*/*', maxBytes: LIMITS.maxHtmlBytes, maxHops: 3 });
        return { ok: res.status >= 200 && res.status < 300, status: res.status, body: res.body, headers: res.headers };
    } catch (e) {
        if (e instanceof HttpError) return null;
        throw e;
    }
}

export function checkSecurityTxt(origin: string, present: boolean): Finding[] {
    if (present) return [];
    return [{
        category: 'data_exposure',
        kind: 'no_security_txt',
        severity: 'low',
        title: 'No security.txt found',
        detail: 'No /.well-known/security.txt is published. It gives security researchers a documented way to report vulnerabilities (RFC 9116).',
        location: `${origin}/.well-known/security.txt`,
        recommendation: 'Publish /.well-known/security.txt with a contact and policy URL.',
    }];
}
