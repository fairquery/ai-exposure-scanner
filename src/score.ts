import type { Category, Finding, ScoreBand, Severity } from './types.js';
import { CATEGORIES, SEVERITY_WEIGHT } from './types.js';

const grade = (s: number): string => (s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 55 ? 'D' : s >= 35 ? 'E' : 'F');

/** Start at 100 and subtract capped penalties per finding. Test/placeholder findings weigh less. */
export function score(findings: Finding[]): ScoreBand & { by_category: Record<Category, number>; counts: Record<Severity, number> } {
    const counts: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
    const byCat: Record<string, number> = Object.fromEntries(CATEGORIES.map((c) => [c, 0]));
    let penalty = 0;
    for (const fnd of findings) {
        counts[fnd.severity] += 1;
        const w = SEVERITY_WEIGHT[fnd.severity] * (fnd.confidence === 'likely_test' ? 0.25 : 1);
        penalty += w;
        byCat[fnd.category] += w;
    }
    const s = Math.max(0, Math.min(100, Math.round(100 - penalty)));
    const by_category = Object.fromEntries(CATEGORIES.map((c) => [c, Math.max(0, Math.round(100 - byCat[c]))])) as Record<Category, number>;
    return { score: s, grade: grade(s), by_category, counts };
}
