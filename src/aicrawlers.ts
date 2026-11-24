import { isAllowed,parseRobots } from './robots.js';
import type { Finding } from './types.js';

/** AI/LLM-related crawlers people most often want to allow or block. train=used for model training; search/answers=retrieval. */
export const AI_BOTS: { ua: string; vendor: string; purpose: 'train' | 'search' | 'both' }[] = [
    { ua: 'GPTBot', vendor: 'OpenAI', purpose: 'train' },
    { ua: 'OAI-SearchBot', vendor: 'OpenAI', purpose: 'search' },
    { ua: 'ChatGPT-User', vendor: 'OpenAI', purpose: 'search' },
    { ua: 'ClaudeBot', vendor: 'Anthropic', purpose: 'train' },
    { ua: 'Claude-Web', vendor: 'Anthropic', purpose: 'search' },
    { ua: 'anthropic-ai', vendor: 'Anthropic', purpose: 'train' },
    { ua: 'Google-Extended', vendor: 'Google', purpose: 'train' },
    { ua: 'GoogleOther', vendor: 'Google', purpose: 'both' },
    { ua: 'Applebot-Extended', vendor: 'Apple', purpose: 'train' },
    { ua: 'Bytespider', vendor: 'ByteDance', purpose: 'train' },
    { ua: 'CCBot', vendor: 'Common Crawl', purpose: 'train' },
    { ua: 'PerplexityBot', vendor: 'Perplexity', purpose: 'search' },
    { ua: 'Perplexity-User', vendor: 'Perplexity', purpose: 'search' },
    { ua: 'Amazonbot', vendor: 'Amazon', purpose: 'both' },
    { ua: 'Meta-ExternalAgent', vendor: 'Meta', purpose: 'train' },
    { ua: 'cohere-ai', vendor: 'Cohere', purpose: 'train' },
    { ua: 'Diffbot', vendor: 'Diffbot', purpose: 'train' },
    { ua: 'Timpibot', vendor: 'Timpi', purpose: 'train' },
];

export interface AiPolicy {
    findings: Finding[];
    summary: {
        robots_present: boolean;
        ai_txt: boolean;
        llms_txt: boolean;
        tdm_noai_meta: boolean;
        bots: { ua: string; vendor: string; purpose: string; allowed: boolean }[];
    };
}

export function analyzeAiPolicy(origin: string, robotsTxt: string | null, aiTxt: boolean, llmsTxt: boolean, metaHtml: string | null): AiPolicy {
    const findings: Finding[] = [];
    const robots = robotsTxt ? parseRobots(robotsTxt) : null;
    const bots = AI_BOTS.map((b) => ({ ...b, allowed: robots ? isAllowed(robots, b.ua, '/') : true }));
    const trainersAllowed = bots.filter((b) => (b.purpose === 'train' || b.purpose === 'both') && b.allowed);
    const noai = metaHtml ? /<meta[^>]+name=["'](?:robots|googlebot)["'][^>]+content=["'][^"']*\bno(?:ai|imageai)\b/i.test(metaHtml) || /\bTDM-Reservation\b/i.test(metaHtml) : false;

    findings.push({
        category: 'ai_policy',
        kind: 'ai_training_crawlers',
        severity: trainersAllowed.length >= 6 ? 'medium' : trainersAllowed.length ? 'low' : 'info',
        title: trainersAllowed.length ? `${trainersAllowed.length} AI training crawler(s) are allowed by robots.txt` : 'AI training crawlers are restricted or no robots.txt rules target them',
        detail: `robots.txt ${robotsTxt ? 'is present' : 'is missing'}. Training-capable bots currently allowed: ${trainersAllowed.map((b) => b.ua).join(', ') || 'none explicitly blocked (default-allow where no rule exists)'}.`,
        location: `${origin}/robots.txt`,
        recommendation: trainersAllowed.length
            ? 'If you do not want your content used for AI model training, add Disallow rules for GPTBot, ClaudeBot, Google-Extended, CCBot, Bytespider and similar, and consider a TDM Reservation / noai meta tag. This is a policy signal, not an enforcement mechanism.'
            : 'No change needed unless you want to allow AI training crawlers.',
        meta: { allowed_trainers: trainersAllowed.map((b) => b.ua) },
    });

    if (!aiTxt && !llmsTxt) {
        findings.push({
            category: 'ai_policy',
            kind: 'no_ai_usage_declaration',
            severity: 'info',
            title: 'No ai.txt or llms.txt found',
            detail: 'The site publishes neither /ai.txt (AI usage preferences) nor /llms.txt (an LLM-friendly content guide). These are optional, emerging conventions.',
            location: origin,
            recommendation: 'Optional: publish /llms.txt to guide LLMs to your canonical content, and /ai.txt to state AI-usage preferences.',
        });
    }
    if (!noai && metaHtml !== null) {
        findings.push({
            category: 'ai_policy',
            kind: 'no_tdm_reservation',
            severity: 'info',
            title: 'No TDM/noai signal on the homepage',
            detail: 'The homepage has no noai/noimageai meta tag or TDM-Reservation signal. These express a preference against text-and-data-mining; they are advisory.',
            location: origin,
            recommendation: 'Optional: add a TDM Reservation header/meta or a noai meta tag if you want to signal opt-out of AI mining.',
        });
    }
    return { findings, summary: { robots_present: !!robotsTxt, ai_txt: aiTxt, llms_txt: llmsTxt, tdm_noai_meta: noai, bots } };
}
