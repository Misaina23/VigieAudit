import type {
  AuditFindingSeverity,
  AuditMission,
  MissionSecurityPosture,
  OwaspControlStatus,
  RawScanFinding,
  ReadinessChecklistKey,
} from './types/audit';

export interface ReadinessItemDefinition {
  key: ReadinessChecklistKey;
  label: string;
  description: string;
  requiredForAudit: boolean;
}

export const READINESS_ITEMS: ReadinessItemDefinition[] = [
  {
    key: 'scope_signed',
    label: 'Lettre de mission & périmètre signés',
    description: 'Autorisation écrite datée précisant les domaines, sous-domaines et chemins exclus.',
    requiredForAudit: true,
  },
  {
    key: 'test_accounts_synthetic',
    label: 'Comptes de test non privilégiés et synthétiques',
    description: 'Comptes dédiés sans données personnelles réelles ni accès de production sensible.',
    requiredForAudit: true,
  },
  {
    key: 'maintenance_window',
    label: 'Créneau horaire validé avec le client',
    description: 'Plage de vérification convenue et alignée sur les dates UTC de la mission.',
    requiredForAudit: true,
  },
  {
    key: 'emergency_contact',
    label: 'Contact d’astreinte technique identifié',
    description: 'Responsable joignable immédiatement en cas d’activation du Kill Switch.',
    requiredForAudit: true,
  },
  {
    key: 'backup_verified',
    label: 'Sauvegarde récente confirmée côté client',
    description: 'Vérification préalable que l’environnement cible dispose d’une sauvegarde restaurable.',
    requiredForAudit: false,
  },
  {
    key: 'waf_allowlist_notified',
    label: 'Équipe SOC / WAF prévenue',
    description: 'Information préalable de la supervision pour éviter les faux positifs d’alerte.',
    requiredForAudit: false,
  },
];

export interface OwaspControlDefinition {
  id: string;
  code: string;
  asvsChapter: string;
  title: string;
  description: string;
  verificationHint: string;
  matchPatterns: RegExp;
}

export const OWASP_TOP10_CATALOG: OwaspControlDefinition[] = [
  {
    id: 'A01',
    code: 'A01:2021',
    asvsChapter: 'ASVS V4 · Contrôle d’accès',
    title: 'Contrôle d’accès défaillant',
    description: 'Vérification des frontières de rôles, autorisations serveur et absence d’accès non autorisé aux ressources.',
    verificationHint: 'Contrôler la séparation des rôles avec des comptes de test dédiés et les règles CORS.',
    matchPatterns: /(access control|authori[sz]ation|idor|privilege|cors|directory listing|path traversal|cwe-200|cwe-284|cwe-285|cwe-639|cwe-22|cwe-942)/i,
  },
  {
    id: 'A02',
    code: 'A02:2021',
    asvsChapter: 'ASVS V9 · Communications & Chiffrement',
    title: 'Défaillances cryptographiques',
    description: 'Qualité TLS, HSTS, certificats, suites de chiffrement et protection des cookies sensibles.',
    verificationHint: 'Vérifier TLS >= 1.2, HSTS actif, redirection HTTPS et attributs Secure/HttpOnly.',
    matchPatterns: /(tls|ssl|cert|cipher|hsts|strict-transport|crypto|weak hash|mixed content|cookie|cwe-295|cwe-311|cwe-319|cwe-326|cwe-327|cwe-614)/i,
  },
  {
    id: 'A03',
    code: 'A03:2021',
    asvsChapter: 'ASVS V5 · Validation & Encodage',
    title: 'Injections et validation des entrées',
    description: 'Prévention des injections SQL, XSS, OS ou de modèles par requêtes paramétrées et encodage contextuel.',
    verificationHint: 'Analyser les constats DAST/SAST/SARIF importés et vérifier la présence d’une CSP stricte.',
    matchPatterns: /(sql|xss|cross.site scripting|injection|command|ssti|ldap|xpath|cwe-79|cwe-89|cwe-78|cwe-77|cwe-94)/i,
  },
  {
    id: 'A04',
    code: 'A04:2021',
    asvsChapter: 'ASVS V1 · Architecture sécurisée',
    title: 'Conception non sécurisée',
    description: 'Modélisation des menaces, séparation des environnements, limitation de débit et garde-fous métier.',
    verificationHint: 'Revoir l’architecture, l’isolation staging/production et la gestion des quotas.',
    matchPatterns: /(rate limit|brute force|design|logic|workflow|anti-automation|cwe-799|cwe-840)/i,
  },
  {
    id: 'A05',
    code: 'A05:2021',
    asvsChapter: 'ASVS V14 · Configuration',
    title: 'Mauvaise configuration de sécurité',
    description: 'En-têtes HTTP (CSP, X-Frame-Options, Referrer-Policy), méthodes HTTP superflues, DNS/SPF/DMARC/CAA et bannières.',
    verificationHint: 'Exécuter les vérifications défensives HTTP/DNS/TLS et inspecter les fichiers exposés.',
    matchPatterns: /(header|csp|content-security-policy|x-frame|x-content-type|permissions-policy|referrer-policy|dmarc|spf|caa|options|trace|server header|source map|misconfig|cwe-16|cwe-693|cwe-1021)/i,
  },
  {
    id: 'A06',
    code: 'A06:2021',
    asvsChapter: 'ASVS V14.2 · Dépendances',
    title: 'Composants vulnérables et obsolètes',
    description: 'Suivi des versions de frameworks, bibliothèques tierces, serveurs web et correctifs CVE connus.',
    verificationHint: 'Corréler les bannières passives et rapports SCA/SARIF avec les avis de sécurité éditeurs.',
    matchPatterns: /(outdated|obsolete|cve-|version|component|library|dependency|jquery|wordpress|nginx|apache|openssl|cwe-1104)/i,
  },
  {
    id: 'A07',
    code: 'A07:2021',
    asvsChapter: 'ASVS V2/V3 · Authentification & Sessions',
    title: 'Identification et authentification de mauvaise qualité',
    description: 'Politique de mots de passe, protection anti-brute-force, durée et révocation des sessions/jetons.',
    verificationHint: 'Vérifier l’expiration des jetons, la révocation au logout, HttpOnly/SameSite et le verrouillage de compte.',
    matchPatterns: /(auth|session|jwt|token|password|login|credential|brute|mfa|csrf|samesite|cwe-287|cwe-307|cwe-352|cwe-384|cwe-798)/i,
  },
  {
    id: 'A08',
    code: 'A08:2021',
    asvsChapter: 'ASVS V10/V14 · Intégrité logicielle',
    title: 'Manque d’intégrité des données et du logiciel',
    description: 'Intégrité des scripts externes (SRI), pipelines CI/CD, mises à jour et désérialisation sûre.',
    verificationHint: 'Vérifier la présence d’attributs Subresource Integrity (SRI) sur les CDN et scripts tiers.',
    matchPatterns: /(sri|subresource integrity|integrity|deserializ|external script|cdn|ci\/cd|cwe-353|cwe-494|cwe-502|cwe-829)/i,
  },
  {
    id: 'A09',
    code: 'A09:2021',
    asvsChapter: 'ASVS V7 · Journalisation',
    title: 'Carence des systèmes de journalisation et de contrôle',
    description: 'Traçabilité des connexions, actions sensibles, alertes d’anomalie et protection des journaux.',
    verificationHint: 'Confirmer la collecte centralisée et l’absence de fuite d’informations sensibles dans les logs.',
    matchPatterns: /(log|audit|monitor|stack trace|debug|verbose error|cwe-532|cwe-778|cwe-209)/i,
  },
  {
    id: 'A10',
    code: 'A10:2021',
    asvsChapter: 'ASVS V12.6 · SSRF',
    title: 'Falsification de requête côté serveur (SSRF)',
    description: 'Validation stricte des URL sortantes, blocage des IP privées/loopback et contrôle des redirections serveur.',
    verificationHint: 'Auditer les fonctionnalités effectuant des appels réseau côté serveur (webhooks, prévisualisation).',
    matchPatterns: /(ssrf|server-side request forgery|open redirect|metadata|169\.254|cwe-918|cwe-601)/i,
  },
];

function normalizeSeverityForPosture(raw: string): AuditFindingSeverity {
  const lower = raw.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  if (lower.includes('crit')) return 'Critique';
  if (lower.includes('elev') || lower.includes('high')) return 'Élevé';
  if (lower.includes('moy') || lower.includes('med')) return 'Moyen';
  if (lower.includes('faib') || lower.includes('low')) return 'Faible';
  return 'Informatif';
}

export interface EvaluatedOwaspControl {
  definition: OwaspControlDefinition;
  effectiveStatus: OwaspControlStatus;
  manualStatus?: OwaspControlStatus;
  suggestedStatus: OwaspControlStatus;
  matchedFindings: Array<{
    id: string;
    title: string;
    severity: AuditFindingSeverity;
    remediationStatus: string;
  }>;
  openCount: number;
  fixedCount: number;
  note?: string;
  updatedBy?: string;
  updatedAt?: string;
}

function findMatchingOwaspId(raw: RawScanFinding, aiRiskType?: string): string {
  if (raw.owaspCategory) {
    const codeMatch = raw.owaspCategory.toUpperCase().match(/A(?:0[1-9]|10)/);
    if (codeMatch && OWASP_TOP10_CATALOG.some((def) => def.id === codeMatch[0])) {
      return codeMatch[0];
    }
  }
  const haystack = `${raw.title} ${raw.category} ${raw.cveOrCwe ?? ''} ${raw.evidence}`;
  for (const def of OWASP_TOP10_CATALOG) {
    if (def.matchPatterns.test(haystack)) {
      return def.id;
    }
  }
  switch (aiRiskType) {
    case 'Injection':
      return 'A03';
    case 'Authentification':
      return 'A07';
    case 'Controle_acces':
      return 'A01';
    case 'Chiffrement':
      return 'A02';
    case 'Mauvaise_configuration':
      return 'A05';
    case 'Fuite_information':
      return 'A09';
    default:
      return 'A05';
  }
}

export function evaluateMissionOwaspMatrix(mission: AuditMission): EvaluatedOwaspControl[] {
  const aiById = new Map(
    (mission.aiInterpretation?.findings ?? []).map((f) => [f.findingId, f]),
  );

  const grouped = new Map<string, EvaluatedOwaspControl['matchedFindings']>();
  for (const def of OWASP_TOP10_CATALOG) {
    grouped.set(def.id, []);
  }

  for (const raw of mission.rawImportedFindings) {
    const ai = aiById.get(raw.id);
    if (ai?.isLikelyFalsePositive) continue;
    const owaspId = findMatchingOwaspId(raw, ai?.riskType);
    const severity = ai?.severity ?? normalizeSeverityForPosture(raw.rawSeverity);
    const remStatus = mission.remediations?.[raw.id]?.status ?? 'open';
    grouped.get(owaspId)?.push({
      id: raw.id,
      title: ai?.title ?? raw.title,
      severity,
      remediationStatus: remStatus,
    });
  }

  const hasBaselineChecks =
    Boolean(mission.passiveRecon) ||
    mission.scans.some((s) => s.status === 'completed');

  return OWASP_TOP10_CATALOG.map((def) => {
    const matchedFindings = grouped.get(def.id) ?? [];
    const fixedCount = matchedFindings.filter(
      (f) => f.remediationStatus === 'fixed' || f.remediationStatus === 'accepted_risk',
    ).length;
    const openCount = matchedFindings.length - fixedCount;

    let suggestedStatus: OwaspControlStatus = 'not_evaluated';
    if (openCount > 0) {
      const hasHigh = matchedFindings.some(
        (f) =>
          f.remediationStatus !== 'fixed' &&
          f.remediationStatus !== 'accepted_risk' &&
          (f.severity === 'Critique' || f.severity === 'Élevé'),
      );
      suggestedStatus = hasHigh ? 'non_compliant' : 'partial';
    } else if (matchedFindings.length > 0 && fixedCount === matchedFindings.length) {
      suggestedStatus = 'compliant';
    } else if (hasBaselineChecks && (def.id === 'A02' || def.id === 'A05')) {
      suggestedStatus = 'compliant';
    }

    const manual = mission.owaspControls?.[def.id];
    const effectiveStatus = manual?.status ?? suggestedStatus;

    return {
      definition: def,
      effectiveStatus,
      manualStatus: manual?.status,
      suggestedStatus,
      matchedFindings,
      openCount,
      fixedCount,
      note: manual?.note,
      updatedBy: manual?.updatedBy,
      updatedAt: manual?.updatedAt,
    };
  });
}

export function computeMissionSecurityPosture(mission: AuditMission): MissionSecurityPosture {
  const aiById = new Map(
    (mission.aiInterpretation?.findings ?? []).map((f) => [f.findingId, f]),
  );

  const severityCounts: Record<AuditFindingSeverity, number> = {
    Critique: 0,
    Élevé: 0,
    Moyen: 0,
    Faible: 0,
    Informatif: 0,
  };

  let totalFindings = 0;
  let activeFindings = 0;
  let fixedFindings = 0;
  let acceptedRiskFindings = 0;
  let falsePositiveCount = 0;
  let penalty = 0;

  const weights: Record<AuditFindingSeverity, number> = {
    Critique: 24,
    Élevé: 14,
    Moyen: 6,
    Faible: 2,
    Informatif: 0,
  };

  for (const raw of mission.rawImportedFindings) {
    totalFindings += 1;
    const ai = aiById.get(raw.id);
    if (ai?.isLikelyFalsePositive) {
      falsePositiveCount += 1;
      continue;
    }

    const sev = ai?.severity ?? normalizeSeverityForPosture(raw.rawSeverity);
    const remStatus = mission.remediations?.[raw.id]?.status ?? 'open';

    if (remStatus === 'fixed') {
      fixedFindings += 1;
      continue;
    }
    if (remStatus === 'accepted_risk') {
      acceptedRiskFindings += 1;
      continue;
    }

    activeFindings += 1;
    severityCounts[sev] += 1;
    penalty += weights[sev];
  }

  const actionableTotal = Math.max(0, totalFindings - falsePositiveCount);
  const resolvedTotal = fixedFindings + acceptedRiskFindings;
  const remediationRatePercent =
    actionableTotal > 0 ? Math.round((resolvedTotal / actionableTotal) * 100) : 100;

  const matrix = evaluateMissionOwaspMatrix(mission);
  const owaspEvaluatedCount = matrix.filter(
    (item) => item.effectiveStatus !== 'not_evaluated',
  ).length;

  const score = Math.max(5, Math.min(100, 100 - Math.min(95, penalty)));
  const grade: MissionSecurityPosture['grade'] =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'E';

  return {
    score,
    grade,
    totalFindings,
    activeFindings,
    fixedFindings,
    acceptedRiskFindings,
    falsePositiveCount,
    remediationRatePercent,
    owaspEvaluatedCount,
    owaspTotalCount: matrix.length,
    severityCounts,
  };
}
