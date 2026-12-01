import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildComplianceNote,
  buildInterpretationSnapshot,
  computeDeltaComparison,
  isModelOverloaded,
} from './aiInterpreter.ts';
import { SAFETY_BOUNDARIES } from '@shared/safetyPolicy';
import type { AiInterpretation, RawScanFinding } from '@shared/types/audit';

test('final compliance note always states the prohibited activities', () => {
  const note = buildComplianceNote('Analyse limitée au périmètre convenu.', 'example.org', 0);

  assert.ok(note.startsWith('Analyse limitée au périmètre convenu.'));
  assert.ok(note.includes(SAFETY_BOUNDARIES));
  assert.equal(note.match(/Limites impératives :/g)?.length, 1);
});

test('final compliance note adds the scope and omitted-findings context', () => {
  const note = buildComplianceNote('', 'example.org', 3);

  assert.ok(note.includes('Analyse limitée au périmètre autorisé (example.org).'));
  assert.ok(note.includes(SAFETY_BOUNDARIES));
  assert.ok(note.includes('3 constat(s) supplémentaire(s) n’ont pas été inclus'));
});

test('Gemini overload errors are distinguished from invalid key and quota errors', () => {
  assert.equal(isModelOverloaded({ status: 503, message: 'UNAVAILABLE' }), true);
  assert.equal(isModelOverloaded({ message: 'This model is currently experiencing high demand.' }), true);
  assert.equal(isModelOverloaded({ message: '{"status":"UNAVAILABLE"}' }), true);
  assert.equal(isModelOverloaded({ status: 400, message: 'API_KEY_INVALID' }), false);
  assert.equal(isModelOverloaded({ status: 429, message: 'RESOURCE_EXHAUSTED' }), false);
  assert.equal(isModelOverloaded(null), false);
});

test('computeDeltaComparison identifies resolved, new, and persistent findings', () => {
  const prevRaw: RawScanFinding[] = [
    {
      id: 'F-1',
      sourceTool: 'owasp_zap',
      title: 'Missing CSP',
      category: 'Headers',
      rawSeverity: 'Medium',
      portOrPath: '/login',
      evidence: 'missing',
    },
    {
      id: 'F-2',
      sourceTool: 'owasp_zap',
      title: 'TLS 1.0 enabled',
      category: 'TLS',
      rawSeverity: 'High',
      portOrPath: ':443',
      evidence: 'tls1.0',
    },
  ];
  const prevInterp: AiInterpretation = {
    generatedAt: '2026-11-01T10:00:00.000Z',
    modelUsed: 'gemini-4-hydrogen',
    executiveSummary: 'Initial run',
    overallRiskLevel: 'Élevé',
    keyPriorities: [],
    findings: [
      {
        findingId: 'F-1',
        title: 'Missing CSP',
        severity: 'Moyen',
        cvssEstimate: 5.0,
        justification: 'j',
        plainLanguageImpact: 'p',
        isLikelyFalsePositive: false,
        defensiveRemediation: 'r',
      },
      {
        findingId: 'F-2',
        title: 'TLS 1.0 enabled',
        severity: 'Élevé',
        cvssEstimate: 7.5,
        justification: 'j',
        plainLanguageImpact: 'p',
        isLikelyFalsePositive: false,
        defensiveRemediation: 'r',
      },
    ],
    complianceNote: 'ok',
  };

  const snapshot = buildInterpretationSnapshot(prevInterp, prevRaw);
  const currRaw: RawScanFinding[] = [
    prevRaw[0]!,
    {
      id: 'F-3',
      sourceTool: 'nuclei',
      title: 'Verbose Server Header',
      category: 'Info',
      rawSeverity: 'Low',
      portOrPath: '/',
      evidence: 'Server: nginx',
    },
  ];

  const delta = computeDeltaComparison(snapshot, currRaw, [
    prevInterp.findings[0]!,
    {
      findingId: 'F-3',
      title: 'Verbose Server Header',
      severity: 'Faible',
      cvssEstimate: 3.1,
      justification: 'j',
      plainLanguageImpact: 'p',
      isLikelyFalsePositive: false,
      defensiveRemediation: 'r',
    },
  ]);

  assert.ok(delta);
  assert.equal(delta.resolvedFindings.length, 1);
  assert.match(delta.resolvedFindings[0]!, /TLS 1\.0/);
  assert.equal(delta.newFindings.length, 1);
  assert.match(delta.newFindings[0]!, /Verbose Server Header/);
  assert.equal(delta.persistentFindings.length, 1);
});
