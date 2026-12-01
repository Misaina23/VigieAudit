import type { AuditFindingSeverity } from './types/audit';

export type CvssAttackVector = 'N' | 'A' | 'L' | 'P';
export type CvssAttackComplexity = 'L' | 'H';
export type CvssPrivilegesRequired = 'N' | 'L' | 'H';
export type CvssUserInteraction = 'N' | 'R';
export type CvssScope = 'U' | 'C';
export type CvssImpact = 'N' | 'L' | 'H';

export interface CvssV31Metrics {
  AV: CvssAttackVector;
  AC: CvssAttackComplexity;
  PR: CvssPrivilegesRequired;
  UI: CvssUserInteraction;
  S: CvssScope;
  C: CvssImpact;
  I: CvssImpact;
  A: CvssImpact;
}

export interface CvssV31Result {
  score: number;
  severity: AuditFindingSeverity;
  vector: string;
  impactScore: number;
  exploitabilityScore: number;
}

export const DEFAULT_CVSS_METRICS: CvssV31Metrics = {
  AV: 'N',
  AC: 'L',
  PR: 'N',
  UI: 'N',
  S: 'U',
  C: 'L',
  I: 'N',
  A: 'N',
};

const AV_WEIGHT: Record<CvssAttackVector, number> = {
  N: 0.85,
  A: 0.62,
  L: 0.55,
  P: 0.2,
};

const AC_WEIGHT: Record<CvssAttackComplexity, number> = {
  L: 0.77,
  H: 0.44,
};

const PR_WEIGHT_UNCHANGED: Record<CvssPrivilegesRequired, number> = {
  N: 0.85,
  L: 0.62,
  H: 0.27,
};

const PR_WEIGHT_CHANGED: Record<CvssPrivilegesRequired, number> = {
  N: 0.85,
  L: 0.68,
  H: 0.5,
};

const UI_WEIGHT: Record<CvssUserInteraction, number> = {
  N: 0.85,
  R: 0.62,
};

const CIA_WEIGHT: Record<CvssImpact, number> = {
  N: 0,
  L: 0.22,
  H: 0.56,
};

function roundUp1(value: number): number {
  const intInput = Math.round(value * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function mapCvssScoreToSeverity(score: number): AuditFindingSeverity {
  if (score >= 9.0) return 'Critique';
  if (score >= 7.0) return 'Élevé';
  if (score >= 4.0) return 'Moyen';
  if (score > 0) return 'Faible';
  return 'Informatif';
}

export function formatCvssV31Vector(metrics: CvssV31Metrics): string {
  return `CVSS:3.1/AV:${metrics.AV}/AC:${metrics.AC}/PR:${metrics.PR}/UI:${metrics.UI}/S:${metrics.S}/C:${metrics.C}/I:${metrics.I}/A:${metrics.A}`;
}

export function parseCvssV31Vector(vector: string): CvssV31Metrics | null {
  const trimmed = vector.trim().toUpperCase();
  if (!trimmed.startsWith('CVSS:3.1/') && !trimmed.startsWith('CVSS:3.0/')) return null;
  const parts = trimmed.split('/').slice(1);
  const map = new Map<string, string>();
  for (const part of parts) {
    const [k, v] = part.split(':');
    if (k && v) map.set(k, v);
  }
  const av = map.get('AV') as CvssAttackVector | undefined;
  const ac = map.get('AC') as CvssAttackComplexity | undefined;
  const pr = map.get('PR') as CvssPrivilegesRequired | undefined;
  const ui = map.get('UI') as CvssUserInteraction | undefined;
  const s = map.get('S') as CvssScope | undefined;
  const c = map.get('C') as CvssImpact | undefined;
  const i = map.get('I') as CvssImpact | undefined;
  const a = map.get('A') as CvssImpact | undefined;

  if (
    !av || !(av in AV_WEIGHT) ||
    !ac || !(ac in AC_WEIGHT) ||
    !pr || !(pr in PR_WEIGHT_UNCHANGED) ||
    !ui || !(ui in UI_WEIGHT) ||
    (s !== 'U' && s !== 'C') ||
    !c || !(c in CIA_WEIGHT) ||
    !i || !(i in CIA_WEIGHT) ||
    !a || !(a in CIA_WEIGHT)
  ) {
    return null;
  }

  return { AV: av, AC: ac, PR: pr, UI: ui, S: s, C: c, I: i, A: a };
}

export function computeCvssV31(metrics: CvssV31Metrics): CvssV31Result {
  const iss =
    1 -
    (1 - CIA_WEIGHT[metrics.C]) *
      (1 - CIA_WEIGHT[metrics.I]) *
      (1 - CIA_WEIGHT[metrics.A]);

  const impact =
    metrics.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const prWeight =
    metrics.S === 'U'
      ? PR_WEIGHT_UNCHANGED[metrics.PR]
      : PR_WEIGHT_CHANGED[metrics.PR];

  const exploitability =
    8.22 *
    AV_WEIGHT[metrics.AV] *
    AC_WEIGHT[metrics.AC] *
    prWeight *
    UI_WEIGHT[metrics.UI];

  let score = 0;
  if (impact > 0) {
    score =
      metrics.S === 'U'
        ? roundUp1(Math.min(impact + exploitability, 10))
        : roundUp1(Math.min(1.08 * (impact + exploitability), 10));
  }

  return {
    score,
    severity: mapCvssScoreToSeverity(score),
    vector: formatCvssV31Vector(metrics),
    impactScore: Math.round(Math.max(0, impact) * 10) / 10,
    exploitabilityScore: Math.round(exploitability * 10) / 10,
  };
}
