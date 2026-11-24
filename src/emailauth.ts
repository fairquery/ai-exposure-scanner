import { resolveTxt } from 'node:dns/promises';

import type { Finding } from './types.js';

type TxtResolver = (name: string) => Promise<string[][]>;

/** DNS answers that really mean "no such record". Anything else (timeout, SERVFAIL, refused) is a failed check, not a missing record. */
const NO_RECORD = new Set(['ENODATA', 'ENOTFOUND']);

async function txt(name: string, resolver: TxtResolver): Promise<string[]> {
    try {
        return (await resolver(name)).map((parts) => parts.join(''));
    } catch (e) {
        const code = (e as { code?: string }).code ?? '';
        if (NO_RECORD.has(code)) return [];
        throw new Error(`TXT ${name}: ${code || (e instanceof Error ? e.message : String(e))}`);
    }
}

/** Check SPF and DMARC DNS records for a domain. Pure DNS TXT lookups (no HTTP). */
export async function checkEmailAuth(domain: string, resolver: TxtResolver = resolveTxt): Promise<{ findings: Finding[]; spf: string | null; dmarc: string | null }> {
    const findings: Finding[] = [];
    const root = domain.replace(/^www\./, '');
    const spfRecords = (await txt(root, resolver)).filter((r) => /^v=spf1\b/i.test(r));
    const dmarcRecords = (await txt(`_dmarc.${root}`, resolver)).filter((r) => /^v=DMARC1\b/i.test(r));
    const spf = spfRecords[0] ?? null;
    const dmarc = dmarcRecords[0] ?? null;

    if (!spf) {
        findings.push({ category: 'email_auth', kind: 'spf_missing', severity: 'medium', title: 'No SPF record', detail: `${root} has no v=spf1 TXT record, so receivers cannot tell which servers may send mail as this domain. This eases spoofing.`, location: `TXT ${root}`, recommendation: 'Publish an SPF record listing your sending servers and end it with -all (or ~all).' });
    } else if (/[?~+]all\s*$/i.test(spf) && !/-all\s*$/i.test(spf)) {
        findings.push({ category: 'email_auth', kind: 'spf_soft', severity: 'low', title: 'SPF does not hard-fail', detail: `SPF record ends with a soft/neutral qualifier instead of -all: ${spf}`, location: `TXT ${root}`, evidence: spf, recommendation: 'Consider ending SPF with -all once you are confident all senders are listed.' });
    }
    if (!dmarc) {
        findings.push({ category: 'email_auth', kind: 'dmarc_missing', severity: 'medium', title: 'No DMARC record', detail: `${root} has no _dmarc TXT record, so there is no policy telling receivers what to do with spoofed mail.`, location: `TXT _dmarc.${root}`, recommendation: 'Publish a DMARC record, starting at p=none with rua reporting and tightening to p=quarantine or p=reject.' });
    } else if (/\bp=none\b/i.test(dmarc)) {
        findings.push({ category: 'email_auth', kind: 'dmarc_none', severity: 'low', title: 'DMARC policy is p=none', detail: `DMARC is monitor-only (p=none): ${dmarc}`, location: `TXT _dmarc.${root}`, evidence: dmarc, recommendation: 'Move to p=quarantine or p=reject once reports look clean.' });
    }
    return { findings, spf, dmarc };
}
