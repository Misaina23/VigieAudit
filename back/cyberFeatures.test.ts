import assert from 'node:assert/strict';
import test from 'node:test';
import type { AuditMission } from '@shared/types/audit';
import { computeCvssV31, parseCvssV31Vector } from '@shared/cvss';
import {
  buildHardeningSheet,
  VULNERABILITY_TEMPLATES,
  WSTG_AUDIT_ITEMS,
} from '@shared/cyberKnowledgeBase';
import { evaluateMissionOwaspMatrix } from '@shared/owaspCatalog';
import { analyzePassiveHtmlDefenses } from './safeChecks/httpHeaders.ts';

function createSampleMission(): AuditMission {
  return {
    id: 'msn-cyber',
    refMission: 'AUD-2026-099',
    clientName: 'Banque Exemple',
    consultantName: 'Auditeur Senior',
    targetUrl: 'https://portal.exemple.mg',
    targetHostname: 'portal.exemple.mg',
    authorizedDomains: ['portal.exemple.mg'],
    exclusions: ['/admin/purge'],
    authorizationRigor: 'signed_document',
    authorizationRef: 'AUTH-99',
    proofSummary: 'chiffré',
    proofEncryptedFingerprint: 'SHA256:99',
    scopeValidation: {
      valid: true,
      reason: 'OK',
      resolvedIps: ['198.51.100.10'],
      checkedAt: '2026-11-30T10:00:00.000Z',
    },
    status: 'en_cours',
    createdAt: '2026-11-30T10:00:00.000Z',
    updatedAt: '2026-11-30T10:00:00.000Z',
    scans: [],
    rawImportedFindings: [],
  };
}

test('computeCvssV31 computes official FIRST base scores and severities accurately', () => {
  const criticalMetrics = parseCvssV31Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.ok(criticalMetrics);
  const critical = computeCvssV31(criticalMetrics);
  assert.equal(critical.score, 9.8);
  assert.equal(critical.severity, 'Critique');

  const xssMetrics = parseCvssV31Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N');
  assert.ok(xssMetrics);
  const xss = computeCvssV31(xssMetrics);
  assert.equal(xss.score, 6.1);
  assert.equal(xss.severity, 'Moyen');

  const zeroMetrics = parseCvssV31Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
  assert.ok(zeroMetrics);
  const zero = computeCvssV31(zeroMetrics);
  assert.equal(zero.score, 0);
  assert.equal(zero.severity, 'Informatif');

  assert.equal(parseCvssV31Vector('CVSS:2.0/AV:N'), null);
  assert.equal(parseCvssV31Vector('invalid-vector'), null);
});

test('VULNERABILITY_TEMPLATES and WSTG_AUDIT_ITEMS remain internally consistent', () => {
  assert.equal(WSTG_AUDIT_ITEMS.length, 12);
  const ids = new Set(WSTG_AUDIT_ITEMS.map((item) => item.id));
  assert.equal(ids.size, WSTG_AUDIT_ITEMS.length);

  for (const tpl of VULNERABILITY_TEMPLATES) {
    const parsed = parseCvssV31Vector(tpl.cvssVector);
    assert.ok(parsed, `Template ${tpl.id} must have a valid CVSS v3.1 vector`);
    const computed = computeCvssV31(parsed);
    assert.equal(computed.score, tpl.cvssScore, `Score mismatch on template ${tpl.id}`);
    assert.equal(computed.severity, tpl.severity, `Severity mismatch on template ${tpl.id}`);
  }
});

test('buildHardeningSheet adapts defensive snippets to observed CORS, cookie, header, and TLS anomalies', () => {
  const mission = createSampleMission();
  mission.passiveRecon = {
    executedAt: '2026-11-30T10:05:00.000Z',
    dnsRecords: { A: ['198.51.100.10'], AAAA: [], MX: [], TXT: [], NS: [], CNAME: [] },
    tls: { valid: false, daysRemaining: 5 },
    http: {
      statusCode: 200,
      securityHeaders: {
        'content-security-policy': { present: false, assessment: 'missing' },
      },
      detectedTechnologies: [],
      cookiesSummary: [{ name: 'sid', httpOnly: false, secure: true, sameSite: 'Lax' }],
    },
  };
  mission.rawImportedFindings.push({
    id: 'MAN-1',
    sourceTool: 'manual',
    title: 'Politique CORS permissive reflétant une origine tierce',
    category: 'Configuration HTTP',
    rawSeverity: 'Élevé',
    portOrPath: '/api/v1/profile',
    evidence: 'Access-Control-Allow-Origin reflété',
    owaspCategory: 'A01:2021',
  });

  const blocks = buildHardeningSheet(mission);
  const blockIds = blocks.map((b) => b.id);
  assert.ok(blockIds.includes('hardening-headers'));
  assert.ok(blockIds.includes('hardening-cookies'));
  assert.ok(blockIds.includes('hardening-cors'));
  assert.ok(blockIds.includes('hardening-tls'));

  const corsBlock = blocks.find((b) => b.id === 'hardening-cors');
  assert.ok(corsBlock?.expressSnippet.includes('https://portal.exemple.mg'));
});

test('analyzePassiveHtmlDefenses detects missing SRI and rel=noopener without triggering on hardened HTML', () => {
  const vulnerableHtml = `
    <html>
      <head>
        <script src="https://cdn.example.com/lib.js"></script>
        <script src="https://cdn.example.com/safe.js" integrity="sha384-abc"></script>
      </head>
      <body>
        <a href="https://external.example" target="_blank">Externe</a>
        <a href="https://safe.example" target="_blank" rel="noopener noreferrer">Sûr</a>
      </body>
    </html>
  `;
  const obs = analyzePassiveHtmlDefenses(vulnerableHtml);
  assert.equal(obs.length, 2);
  assert.equal(obs[0]?.cveOrCwe, 'CWE-353');
  assert.equal(obs[1]?.cveOrCwe, 'CWE-1022');

  const safeHtml = `
    <html>
      <head><script src="https://cdn.example.com/safe.js" integrity="sha384-abc"></script></head>
      <body><a href="https://safe.example" target="_blank" rel="noopener">OK</a></body>
    </html>
  `;
  assert.equal(analyzePassiveHtmlDefenses(safeHtml).length, 0);
});

test('evaluateMissionOwaspMatrix honors explicit owaspCategory on manual findings', () => {
  const mission = createSampleMission();
  mission.rawImportedFindings.push({
    id: 'MAN-LOG',
    sourceTool: 'manual',
    title: 'Anomalie métier spécifique',
    category: 'Métier',
    rawSeverity: 'Élevé',
    portOrPath: '/api/checkout',
    evidence: 'Étape contournée',
    owaspCategory: 'A04:2021',
  });

  const matrix = evaluateMissionOwaspMatrix(mission);
  const a04 = matrix.find((item) => item.definition.id === 'A04');
  assert.ok(a04);
  assert.equal(a04.openCount, 1);
  assert.equal(a04.suggestedStatus, 'non_compliant');
});
