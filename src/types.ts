export const VERSION = '1.0';
export const SCHEMA_VERSION = '1.0.0';
export const ROBOTS_AGENT = 'FairqueryExposureScanner';
export const USER_AGENT = `${ROBOTS_AGENT}/${VERSION} (+https://getfairquery.com; info@getfairquery.com)`;
export const GITHUB_API = 'https://api.github.com';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);
export const SEVERITY_WEIGHT: Record<Severity, number> = { info: 0, low: 3, medium: 8, high: 18, critical: 35 };

export const CATEGORIES = ['secrets', 'exposed_files', 'ai_policy', 'data_exposure', 'headers', 'email_auth'] as const;
export type Category = (typeof CATEGORIES)[number];

export const CHARGE_EVENTS = {
    domainScanned: 'domain-scanned',
    repoScanned: 'repo-scanned',
    findingReported: 'finding-reported',
} as const;

/** Proposed Store prices (used only for the run-summary estimate; no pricing is set on the Actor). */
export const LIST_PRICES_USD: Record<string, number> = {
    'domain-scanned': 0.039,
    'repo-scanned': 0.0039,
    'finding-reported': 0.0019,
};

export const LIMITS = {
    maxDomains: 20,
    maxRepos: 300,
    maxRepoFiles: 40, // candidate text files fetched per repo for secret scanning
    maxFileBytes: 1_000_000,
    maxPagesForPii: 20,
    maxHtmlBytes: 3_000_000,
    maxJsonBytes: 20_000_000,
    maxWellKnownPaths: 40,
    maxFindings: 2_000,
    maxPreview: 48,
    maxPatternLength: 200,
};

export const DEFAULTS = {
    requestTimeoutMs: 20_000,
    hostDelayMs: 1_500,
    minHostDelayMs: 1_000,
    maxCrawlDelayS: 30,
    parallelHosts: 4,
    robotsCacheMs: 24 * 3600_000,
    discoveryCacheMs: 30 * 24 * 3600_000,
    githubDelayMs: 250, // GitHub API/CDN: lighter gap than website crawling // polite gap between GitHub API calls
};

export interface Finding {
    category: Category;
    kind: string;
    severity: Severity;
    title: string;
    detail: string;
    location: string; // URL, repo path, DNS name
    evidence?: string; // redacted/safe preview only, never a full secret
    recommendation: string;
    confidence?: 'likely_valid' | 'likely_test' | 'unknown';
    meta?: Record<string, unknown>;
}

export interface ScanTarget {
    domain: string | null; // registrable host to scan on the web
    githubOrg: string | null;
}

export interface ScoreBand {
    score: number; // 0-100, higher is better
    grade: string; // A..F
}
