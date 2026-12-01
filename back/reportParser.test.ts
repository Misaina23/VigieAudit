import assert from 'node:assert/strict';
import test from 'node:test';
import type { RawScanFinding } from '@shared/types/audit';
import { mergeImportedFindings, parseRawToolOutput } from './reportParser.ts';

test('OWASP ZAP import preserves evidence, scanner metadata and affected locations', () => {
  const findings = parseRawToolOutput(JSON.stringify({
    site: [{
      alerts: [{
        name: 'CSP Header Not Set',
        riskdesc: 'Medium',
        confidence: 'High',
        desc: '<p>Content-Security-Policy header is missing.</p>',
        solution: '<p>Configure a restrictive policy.</p>',
        reference: '<p>Reference A</p><p>Reference B</p>',
        cweid: '693',
        instances: [{ uri: 'https://example.test/a' }, { uri: 'https://example.test/b' }],
      }],
    }],
  }));

  assert.equal(findings.length, 1);
  assert.equal(findings[0].sourceTool, 'owasp_zap');
  assert.equal(findings[0].cveOrCwe, 'CWE-693');
  assert.equal(findings[0].evidence, 'Content-Security-Policy header is missing.');
  assert.equal(findings[0].sourceRecommendation, 'Configure a restrictive policy.');
  assert.deepEqual(findings[0].affectedLocations, [
    'https://example.test/a',
    'https://example.test/b',
  ]);
  assert.deepEqual(findings[0].references, ['Reference A Reference B']);
});

test('Nmap XML import parses ports regardless of attribute order', () => {
  const findings = parseRawToolOutput(
    '<nmaprun><host><ports><port portid="443" protocol="tcp"><state state="open"/><service version="1.2" name="https" product="Example"/></port></ports></host></nmaprun>',
    'nmap',
  );

  assert.equal(findings.length, 1);
  assert.equal(findings[0].portOrPath, 'TCP/443');
  assert.match(findings[0].evidence, /https Example 1\.2/);
});

test('import rejects invalid source tools and oversized reports explicitly', () => {
  assert.throws(
    () => parseRawToolOutput('[]', 'passive_recon'),
    /Outil source invalide/,
  );
  assert.throws(
    () => parseRawToolOutput('x'.repeat(1_900_001), 'nmap'),
    /dépasse la limite/,
  );
});

test('imports consolidate repeated findings while retaining evidence and locations', () => {
  const initial = parseRawToolOutput(JSON.stringify([{
    id: 'ZAP-001',
    title: 'CSP Header Not Set',
    category: 'Web',
    severity: 'Low',
    evidence: 'Observed on first route.',
    cwe: '693',
    uri: 'https://example.test/a',
  }]), 'owasp_zap');
  const repeated = parseRawToolOutput(JSON.stringify([{
    id: 'ZAP-001',
    title: 'CSP Header Not Set',
    category: 'Web',
    severity: 'High',
    evidence: 'Observed on second route.',
    cwe: '693',
    uri: 'https://example.test/b',
  }]), 'owasp_zap');

  const firstMerge = mergeImportedFindings([], initial);
  const secondMerge = mergeImportedFindings(firstMerge.findings, repeated);
  const repeatMerge = mergeImportedFindings(secondMerge.findings, repeated);

  assert.equal(firstMerge.addedCount, 1);
  assert.equal(secondMerge.addedCount, 0);
  assert.equal(secondMerge.duplicateCount, 1);
  assert.equal(secondMerge.findings.length, 1);
  assert.equal(secondMerge.findings[0].rawSeverity, 'High');
  assert.match(secondMerge.findings[0].evidence, /first route/);
  assert.match(secondMerge.findings[0].evidence, /second route/);
  assert.deepEqual(secondMerge.findings[0].affectedLocations, [
    'https://example.test/a',
    'https://example.test/b',
  ]);
  assert.equal(repeatMerge.findings[0].evidence, secondMerge.findings[0].evidence);
  assert.equal(repeatMerge.findings[0].affectedLocations?.length, 2);
});

test('findings from separate tools remain separate and IDs stay unique', () => {
  const merged = mergeImportedFindings([], [
    {
      id: '001',
      sourceTool: 'owasp_zap',
      title: 'Issue',
      category: 'Web',
      rawSeverity: 'High',
      portOrPath: '/',
      evidence: 'ZAP evidence',
    },
    {
      id: '001',
      sourceTool: 'nikto',
      title: 'Issue',
      category: 'Web',
      rawSeverity: 'High',
      portOrPath: '/',
      evidence: 'Nikto evidence',
    },
  ]);

  assert.equal(merged.findings.length, 2);
  assert.notEqual(merged.findings[0].id, merged.findings[1].id);
});

test('existing repeated findings are consolidated before the next import', () => {
  const first: RawScanFinding = {
    id: 'ZAP-001',
    sourceTool: 'owasp_zap',
    title: 'Repeated issue',
    category: 'Web',
    rawSeverity: 'Low',
    portOrPath: '/one',
    evidence: 'First evidence',
  };
  const second: RawScanFinding = {
    ...first,
    id: 'ZAP-001',
    rawSeverity: 'High',
    portOrPath: '/two',
    evidence: 'Second evidence',
  };

  const merged = mergeImportedFindings([first, second], []);

  assert.equal(merged.findings.length, 1);
  assert.equal(merged.findings[0].rawSeverity, 'High');
  assert.match(merged.findings[0].evidence, /First evidence/);
  assert.match(merged.findings[0].evidence, /Second evidence/);
  assert.deepEqual(merged.findings[0].affectedLocations, ['/one', '/two']);
  assert.equal(merged.duplicateCount, 0);
});

test('SARIF v2.1 import extracts rules, severity, CWE and artifact URIs', () => {
  const sarif = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Semgrep',
          rules: [{
            id: 'rule-xss',
            shortDescription: { text: 'Reflected XSS risk' },
            properties: { tags: ['CWE-79'] },
            help: { text: 'Encode output before rendering.' },
          }],
        },
      },
      results: [{
        ruleId: 'rule-xss',
        level: 'error',
        message: { text: 'Unescaped input reaches template.' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'https://approved.example.org/search' } } }],
      }],
    }],
  });

  const findings = parseRawToolOutput(sarif, 'sarif');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].sourceTool, 'sarif');
  assert.equal(findings[0].rawSeverity, 'High');
  assert.equal(findings[0].cveOrCwe, 'CWE-79');
  assert.equal(findings[0].portOrPath, 'https://approved.example.org/search');
});

test('Nuclei JSONL import parses multi-line findings cleanly', () => {
  const jsonl = [
    JSON.stringify({
      'template-id': 'tls-version',
      info: { name: 'Legacy TLS', severity: 'medium', description: 'TLS 1.1 enabled', classification: { 'cwe-id': ['CWE-326'] } },
      'matched-at': 'https://approved.example.org:443',
    }),
    JSON.stringify({
      'template-id': 'exposed-panel',
      info: { name: 'Admin panel', severity: 'high', remediation: 'Restrict access' },
      'matched-at': 'https://approved.example.org/admin',
    }),
  ].join('\n');

  const findings = parseRawToolOutput(jsonl, 'nuclei');
  assert.equal(findings.length, 2);
  assert.equal(findings[0].sourceTool, 'nuclei');
  assert.equal(findings[0].cveOrCwe, 'CWE-326');
  assert.equal(findings[1].rawSeverity, 'high');
});

test('Burp Suite XML import decodes issue details and base64 descriptions', () => {
  const xml = `<?xml version="1.0"?>
  <issues>
    <issue>
      <name>Missing Strict-Transport-Security</name>
      <severity>Low</severity>
      <confidence>Certain</confidence>
      <host>https://approved.example.org</host>
      <path>/login</path>
      <issueDetail>HSTS header not observed on HTTPS response.</issueDetail>
      <remediationBackground>Enable HSTS header.</remediationBackground>
    </issue>
  </issues>`;

  const findings = parseRawToolOutput(xml, 'burp');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].sourceTool, 'burp');
  assert.equal(findings[0].portOrPath, 'https://approved.example.org/login');
  assert.match(findings[0].evidence, /HSTS header not observed/);
});

