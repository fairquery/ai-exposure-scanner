import type { Severity } from './types.js';
import { LIMITS } from './types.js';

export interface SecretRule {
    id: string;
    desc: string;
    re: RegExp;
    severity: Severity;
    group?: number; // capture group holding the secret itself (default: whole match)
    entropy?: number; // minimum Shannon entropy of the secret for a "likely valid" call
}

/**
 * gitleaks / trufflehog-style detectors for common credential formats. Each `re` is anchored to a prefix or
 * a key-assignment so the false-positive rate stays low. The matched secret is never emitted in full; callers
 * mask it with redact() and only keep a short preview.
 */
export const RULES: SecretRule[] = [
    { id: 'aws-access-key-id', desc: 'AWS Access Key ID', re: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16})\b/, severity: 'high' },
    { id: 'aws-secret-access-key', desc: 'AWS Secret Access Key', re: /\baws_secret_access_key\s*[=:]\s*["']?([A-Za-z0-9/+]{40})["']?/i, group: 1, severity: 'critical', entropy: 4.0 },
    { id: 'github-pat', desc: 'GitHub Personal Access Token', re: /\b(ghp_[A-Za-z0-9]{36})\b/, severity: 'critical', entropy: 3.0 },
    { id: 'github-oauth', desc: 'GitHub OAuth / app token', re: /\b(gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{36})\b/, severity: 'critical' },
    { id: 'github-fine-grained', desc: 'GitHub fine-grained token', re: /\b(github_pat_[A-Za-z0-9_]{82})\b/, severity: 'critical' },
    { id: 'slack-token', desc: 'Slack token', re: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/, severity: 'high' },
    { id: 'slack-webhook', desc: 'Slack webhook URL', re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9]+)/, severity: 'medium' },
    { id: 'google-api-key', desc: 'Google API key', re: /\b(AIza[0-9A-Za-z_-]{35})\b/, severity: 'high' },
    { id: 'gcp-sa-key', desc: 'Google service-account private key block', re: /"type":\s*"service_account"/, severity: 'critical' },
    { id: 'stripe-secret', desc: 'Stripe secret/restricted key', re: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/, severity: 'critical' },
    { id: 'stripe-test', desc: 'Stripe test key', re: /\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b/, severity: 'low' },
    { id: 'sendgrid', desc: 'SendGrid API key', re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/, severity: 'high' },
    { id: 'twilio', desc: 'Twilio API key', re: /\b(SK[0-9a-fA-F]{32})\b/, severity: 'high' },
    { id: 'openai', desc: 'OpenAI API key', re: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/, severity: 'high', entropy: 3.2 },
    { id: 'anthropic', desc: 'Anthropic API key', re: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/, severity: 'high' },
    { id: 'npm-token', desc: 'npm access token', re: /\b(npm_[A-Za-z0-9]{36})\b/, severity: 'high' },
    { id: 'jwt', desc: 'JSON Web Token', re: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/, severity: 'low' },
    { id: 'private-key', desc: 'Private key block', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/, severity: 'critical' },
    { id: 'generic-secret-assignment', desc: 'Hard-coded password/secret assignment', re: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:]\s*["']([^"'\s]{8,})["']/i, group: 1, severity: 'medium', entropy: 3.3 },
    { id: 'postgres-url', desc: 'Database connection string with credentials', re: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:@\s/"']+:[^@\s/"']+@[^\s/"']+)/, severity: 'high' },
];

const PLACEHOLDER = /^(?:x{4,}|0{4,}|1234|test|sample|example|changeme|placeholder|your[_-]?(?:key|token|secret)|dummy|fake|redacted|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})/i;
const PLACEHOLDER_CONTAINS = /example|placeholder|dummy|yourkey|your_token|redacted|xxxxxxxx|notarealkey|insert[_-]?your/i;

export function shannon(s: string): number {
    if (!s) return 0;
    const freq = new Map<string, number>();
    for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
    let h = 0;
    for (const c of freq.values()) {
        const p = c / s.length;
        h -= p * Math.log2(p);
    }
    return h;
}

/** Keep the first 2 and last 2 characters, redact the middle. Never returns the full secret. */
export function redact(secret: string): string {
    const s = secret.length > LIMITS.maxPreview ? secret.slice(0, LIMITS.maxPreview) : secret;
    if (s.length <= 6) return `${s.slice(0, 1)}${'*'.repeat(Math.max(1, s.length - 1))}`;
    return `${s.slice(0, 2)}${'*'.repeat(Math.min(8, s.length - 4))}${s.slice(-2)} (len ${secret.length})`;
}

export interface SecretHit {
    rule: SecretRule;
    secret: string;
    lineNumber: number;
    lineText: string;
    confidence: 'likely_valid' | 'likely_test' | 'unknown';
}

const isTestPath = (path: string) => /(?:^|\/)(?:test|tests|spec|fixtures?|examples?|sample|mock|__tests__|e2e|demo)(?:\/|$)|\.(?:test|spec|example|sample|dist\.map)\b|\.example$|\.sample$|\.dist$/i.test(path);

/** Scan text for secrets. `path` tunes the test-vs-real call. Returns at most one hit per rule per line. */
export function scanText(text: string, path = ''): SecretHit[] {
    const hits: SecretHit[] = [];
    const lines = text.split(/\r?\n/);
    const testy = isTestPath(path);
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > 4000) continue; // minified blobs: skip to avoid noise and ReDoS pressure
        for (const rule of RULES) {
            const m = rule.re.exec(line);
            if (!m) continue;
            const secret = (rule.group ? m[rule.group] : m[1] ?? m[0]) ?? m[0];
            let confidence: SecretHit['confidence'] = 'unknown';
            if (PLACEHOLDER.test(secret) || PLACEHOLDER_CONTAINS.test(secret) || testy || rule.id === 'stripe-test') confidence = 'likely_test';
            else if (rule.entropy ? shannon(secret) >= rule.entropy : secret.length >= 16) confidence = 'likely_valid';
            hits.push({ rule, secret, lineNumber: i + 1, lineText: line.trim().slice(0, 200), confidence });
        }
    }
    return hits;
}
