import type { Finding, Counts, Grade, Confidence } from '../types.js';

const WEIGHTS: Record<Finding['severity'], number> = {
  critical: 35,
  high: 15,
  medium: 6,
  low: 2,
  info: 0,
};

/**
 * Confidence scales a finding's weight. A low-confidence finding (e.g. a pattern
 * in a docs/content file, or a "possible — verify" match) barely moves the score,
 * so a false positive cannot tank the grade; a high-confidence finding counts in
 * full. This is what keeps one documentation example from forcing an F.
 */
const CONF_MULT: Record<Confidence, number> = {
  high: 1,
  medium: 0.5,
  low: 0.15,
};

/** A "confirmed" finding is one we're reasonably sure is real (not low-confidence). */
function isConfirmed(f: Finding): boolean {
  return f.confidence !== 'low';
}

/**
 * "Good to have" hardening (e.g. missing security headers) together costs at
 * most this many points, however many there are.
 */
export const GOOD_TO_HAVE_MAX_POINTS = 2;

/** Severity counts. "Good to have" findings are counted apart, never as a severity. */
export function countBySeverity(findings: Finding[]): Counts {
  // goodToHave is always written (even 0) so a merge-write never leaves a stale count.
  const counts: Counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, passed: 0, goodToHave: 0 };
  for (const f of findings) {
    if (f.goodToHave) counts.goodToHave!++;
    else counts[f.severity]++;
  }
  return counts;
}

/** Weighted score of the real issues, floored at 0. Weight = severity × confidence multiplier. */
function coreScore(findings: Finding[]): number {
  let score = 100;
  for (const f of findings) if (!f.goodToHave) score -= WEIGHTS[f.severity] * CONF_MULT[f.confidence];
  return Math.max(0, Math.round(score));
}

/**
 * Weighted score. "Good to have" findings cost at most GOOD_TO_HAVE_MAX_POINTS
 * in total, can never pull the score below the B line (75) on their own, and
 * never move a score that is already below it.
 */
export function computeScore(findings: Finding[]): number {
  const core = coreScore(findings);
  let extra = 0;
  for (const f of findings) if (f.goodToHave) extra += WEIGHTS[f.severity] * CONF_MULT[f.confidence];
  extra = Math.min(GOOD_TO_HAVE_MAX_POINTS, Math.round(extra));
  if (core < 75) return core;
  return Math.max(75, core - extra);
}

/**
 * Map score → A–F. Any CONFIRMED (non-low-confidence) CRITICAL caps the grade at
 * D, no matter the numeric score (a single confirmed critical means the app is
 * not safe to charge on). A low-confidence "critical" does NOT cap — otherwise a
 * documentation false positive could force a D/F on an otherwise-clean app.
 */
export function scoreToGrade(score: number, confirmedCriticalCount: number): Grade {
  let grade: Grade;
  if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';

  if (confirmedCriticalCount > 0 && (grade === 'A' || grade === 'B' || grade === 'C')) {
    grade = 'D';
  }
  return grade;
}

export function grade(findings: Finding[]): { grade: Grade; score: number; counts: Counts } {
  const counts = countBySeverity(findings);
  const score = computeScore(findings);
  const confirmedCritical = findings.filter((f) => f.severity === 'critical' && isConfirmed(f)).length;
  return { grade: scoreToGrade(score, confirmedCritical), score, counts };
}
