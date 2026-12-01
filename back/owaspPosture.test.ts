import assert from 'node:assert/strict';
import test from 'node:test';
import type { AuditMission } from '@shared/types/audit';
import {
  computeMissionSecurityPosture,
  evaluateMissionOwaspMatrix,
} from '@shared/owaspCatalog';

function createBaseMission(): AuditMission {
  return {
    id: 'msn-test',
    refMission: 'AUD-2026-001',
    clientName: 'Client Exemple',
    consultantName: 'Auditeur',
    targetUrl: 'https://app.example.org',
    targetHostname: 'app.example.org',
    authorizedDomains: ['app.example.org'],
    exclusions: [],
    authorizationRigor: 'signed_document',
    authorizationRef: 'AUTH-1',
    proofSummary: 'chiffré',
    proofEncryptedFingerprint: 'SHA256:TEST',
    scopeValidation: {
      valid: true,
      reason: 'OK',
      resolvedIps: ['93.184.216.34'],
      checkedAt: '2026-11-30T10:00:00.000Z',
    },
    status: 'en_cours',
    createdAt: '2026-11-30T10:00:00.000Z',
    updatedAt: '2026-11-30T10:00:00.000Z',
    scans: [],
    rawImportedFindings: [
      {
        id: 'F-TLS',
        sourceTool: 'safe_checks',
        title: 'TLS 1.0 protocol accepted',
        category: 'TLS',
        rawSeverity: 'High',
        portOrPath: ':443',
        evidence: 'Legacy TLS',
      },
      {
        id: 'F-CSP',
        sourceTool: 'owasp_zap',
        title: 'Content-Security-Policy header missing',
        category: 'Headers',
        rawSeverity: 'Medium',
        portOrPath: '/',
        evidence: 'Missing CSP',
      },
      {
        id: 'F-FP',
        sourceTool: 'nuclei',
        title: 'Possible verbose server header',
        category: 'Misconfiguration',
        rawSeverity: 'Low',
        portOrPath: '/',
        evidence: 'Server header',
      },
    ],
    aiInterpretation: {
      generatedAt: '2026-11-30T11:00:00.000Z',
      modelUsed: 'gemini-4-hydrogen',
      executiveSummary: 'Synthèse',
      overallRiskLevel: 'Élevé',
      keyPriorities: [],
      complianceNote: 'OK',
      findings: [
        {
          findingId: 'F-TLS',
          title: 'TLS 1.0 protocol accepted',
          severity: 'Élevé',
          cvssEstimate: 7.4,
          justification: 'j',
          plainLanguageImpact: 'p',
          isLikelyFalsePositive: false,
          defensiveRemediation: 'Disable TLS 1.0',
        },
        {
          findingId: 'F-CSP',
          title: 'Content-Security-Policy header missing',
          severity: 'Moyen',
          cvssEstimate: 5.3,
          justification: 'j',
          plainLanguageImpact: 'p',
          isLikelyFalsePositive: false,
          defensiveRemediation: 'Add CSP',
        },
        {
          findingId: 'F-FP',
          title: 'Possible verbose server header',
          severity: 'Faible',
          cvssEstimate: 2.0,
          justification: 'j',
          plainLanguageImpact: 'p',
          isLikelyFalsePositive: true,
          falsePositiveReason: 'Behind CDN proxy',
          defensiveRemediation: 'None',
        },
      ],
    },
  };
}

test('evaluateMissionOwaspMatrix maps findings to OWASP categories and updates on remediation or manual override', () => {
  const mission = createBaseMission();
  const matrix = evaluateMissionOwaspMatrix(mission);
  const a02 = matrix.find((item) => item.definition.id === 'A02');
  const a05 = matrix.find((item) => item.definition.id === 'A05');

  assert.ok(a02 && a05);
  assert.equal(a02.suggestedStatus, 'non_compliant');
  assert.equal(a05.suggestedStatus, 'partial');
  assert.equal(a05.matchedFindings.length, 1); // F-FP excluded as false positive

  mission.remediations = {
    'F-TLS': { status: 'fixed', updatedAt: '2026-11-30T12:00:00.000Z' },
  };
  mission.owaspControls = {
    A01: { status: 'compliant', note: 'Vérifié avec comptes de test', updatedAt: '2026-11-30T12:00:00.000Z' },
  };

  const updated = evaluateMissionOwaspMatrix(mission);
  assert.equal(updated.find((i) => i.definition.id === 'A02')?.suggestedStatus, 'compliant');
  assert.equal(updated.find((i) => i.definition.id === 'A01')?.effectiveStatus, 'compliant');
});

test('computeMissionSecurityPosture reflects active severity penalties, remediation progress, and false positives', () => {
  const mission = createBaseMission();
  const initialPosture = computeMissionSecurityPosture(mission);

  // Active: F-TLS (Élevé = -14), F-CSP (Moyen = -6), F-FP (false positive excluded) => 100 - 20 = 80 (Grade B)
  assert.equal(initialPosture.score, 80);
  assert.equal(initialPosture.grade, 'B');
  assert.equal(initialPosture.activeFindings, 2);
  assert.equal(initialPosture.falsePositiveCount, 1);
  assert.equal(initialPosture.remediationRatePercent, 0);

  mission.remediations = {
    'F-TLS': { status: 'fixed', updatedAt: '2026-11-30T12:00:00.000Z' },
    'F-CSP': { status: 'fixed', updatedAt: '2026-11-30T12:00:00.000Z' },
  };
  const remediatedPosture = computeMissionSecurityPosture(mission);
  assert.equal(remediatedPosture.score, 100);
  assert.equal(remediatedPosture.grade, 'A');
  assert.equal(remediatedPosture.remediationRatePercent, 100);
});
