import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import test from 'node:test';
import type { PassiveReconResult } from '@shared/types/audit';
import {
  extractPassiveFindings,
  inspectHtmlResponse,
  parseAdvertisedMethods,
  requestPinnedHttp,
} from './passiveRecon.ts';

test('HTTP GET and OPTIONS checks connect to the validated IP, not a second DNS result', async () => {
  const server = createServer((req, res) => {
    assert.equal(req.url, '/health?check=1');
    if (req.method === 'OPTIONS') {
      res.setHeader('Allow', 'GET, HEAD, OPTIONS');
      res.statusCode = 204;
      res.end();
      return;
    }
    res.setHeader('content-type', 'text/plain');
    res.end('local test response');
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  try {
    const address = server.address();
    assert.ok(address && typeof address !== 'string');

    const result = await requestPinnedHttp(
      new URL(`http://does-not-resolve.invalid:${address.port}/health?check=1`),
      '127.0.0.1',
    );

    assert.equal(result.statusCode, 200);
    assert.equal(result.body, 'local test response');

    const optionsResult = await requestPinnedHttp(
      new URL(`http://does-not-resolve.invalid:${address.port}/health?check=1`),
      '127.0.0.1',
      'OPTIONS',
    );
    assert.equal(optionsResult.statusCode, 204);
    assert.equal(optionsResult.headers.get('allow'), 'GET, HEAD, OPTIONS');
    assert.equal(optionsResult.body, '');
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
});

test('advertised methods are normalized, deduplicated and invalid tokens ignored', () => {
  assert.deepEqual(
    parseAdvertisedMethods('get, HEAD, options, GET, bad method'),
    ['GET', 'HEAD', 'OPTIONS'],
  );
  assert.deepEqual(parseAdvertisedMethods(null), []);
});

test('risky advertised methods create a low-confidence configuration observation only', () => {
  const recon: PassiveReconResult = {
    executedAt: new Date().toISOString(),
    targetHost: 'example.test',
    resolvedIps: ['203.0.113.10'],
    dnsRecords: { A: [], AAAA: [], MX: [], TXT: [], NS: [], CNAME: [] },
    tls: { valid: true },
    http: {
      statusCode: 200,
      optionsStatusCode: 200,
      advertisedMethods: ['GET', 'DELETE', 'OPTIONS'],
      securityHeaders: {},
      cookiesSummary: [],
      detectedTechnologies: [],
    },
  };

  const findings = extractPassiveFindings(recon, new URL('https://example.test/'));
  const methodFinding = findings.find((finding) =>
    finding.title === 'Méthodes HTTP sensibles annoncées par OPTIONS',
  );

  assert.ok(methodFinding);
  assert.equal(methodFinding.rawSeverity, 'Low');
  assert.match(methodFinding.evidence, /aucune de ces méthodes n’a été appelée/);
  assert.match(methodFinding.evidence, /DELETE/);
});

test('safe advertised methods alone do not create a sensitive-method observation', () => {
  const recon: PassiveReconResult = {
    executedAt: new Date().toISOString(),
    targetHost: 'example.test',
    resolvedIps: ['203.0.113.10'],
    dnsRecords: { A: [], AAAA: [], MX: [], TXT: [], NS: [], CNAME: [] },
    tls: { valid: true },
    http: {
      statusCode: 200,
      optionsStatusCode: 200,
      advertisedMethods: ['GET', 'HEAD', 'OPTIONS'],
      securityHeaders: {},
      cookiesSummary: [],
      detectedTechnologies: [],
    },
  };

  assert.equal(
    extractPassiveFindings(recon, new URL('https://example.test/'))
      .some((finding) => finding.title === 'Méthodes HTTP sensibles annoncées par OPTIONS'),
    false,
  );
});

test('HTML inspection identifies insecure password forms without submitting them', () => {
  const findings = inspectHtmlResponse(
    '<form action="http://login.example.test/session"><input type="password" name="password"></form>',
    new URL('https://app.example.test/login'),
  );

  const passwordFinding = findings.find((finding) => finding.id === 'PASSIVE-HTML-PASSWORD-HTTP');
  assert.ok(passwordFinding);
  assert.equal(passwordFinding.rawSeverity, 'High');
  assert.match(passwordFinding.evidence, /http:\/\/login\.example\.test\/session/);
  assert.match(passwordFinding.evidence, /Aucun formulaire n’a été soumis/);

  const externalFormFinding = findings.find((finding) => finding.id === 'PASSIVE-HTML-EXTERNAL-FORM');
  assert.ok(externalFormFinding);
  assert.match(externalFormFinding.evidence, /login\.example\.test/);
});

test('HTML inspection flags password forms using GET or the default method but not POST', () => {
  const findings = inspectHtmlResponse(
    '<form action="/login"><input type="password" name="password"></form><form method="GET" action="/sign-in"><input type="password" name="pass"></form><form method="post" action="/session"><input type="password" name="secret"></form>',
    new URL('https://app.example.test/login'),
  );

  const finding = findings.find((item) => item.id === 'PASSIVE-HTML-PASSWORD-GET');
  assert.ok(finding);
  assert.equal(finding.rawSeverity, 'Medium');
  assert.match(finding.evidence, /2 formulaire/);
  assert.match(finding.evidence, /Aucun formulaire n’a été soumis/);
  assert.match(finding.remediationAdvice ?? '', /method="post"/);
  assert.equal(findings.filter((item) => item.id === 'PASSIVE-HTML-PASSWORD-GET').length, 1);
});

test('HTML inspection identifies mixed content, external scripts and source map references', () => {
  const findings = inspectHtmlResponse(
    '<html><head><script src="https://cdn.example.test/app.js"></script><script src="https://cdn.example.test/vendor.js" integrity="sha384-test"></script></head><body><img src="http://assets.example.test/logo.png"><script>//# sourceMappingURL=app.js.map</script></body></html>',
    new URL('https://app.example.test/'),
  );

  assert.ok(findings.some((finding) => finding.id === 'PASSIVE-HTML-MIXED-CONTENT'));
  const externalScriptFinding = findings.find((finding) => finding.id === 'PASSIVE-HTML-EXTERNAL-SCRIPT');
  assert.ok(externalScriptFinding);
  assert.match(externalScriptFinding.evidence, /cdn\.example\.test/);
  assert.ok(findings.some((finding) => finding.id === 'PASSIVE-HTML-SOURCE-MAP'));
});

test('HTML inspection avoids reporting safe forms or ordinary external redirects', () => {
  const findings = inspectHtmlResponse(
    '<form method="post" action="/session"><input type="password" name="password"></form><img src="https://assets.example.test/logo.png">',
    new URL('https://app.example.test/login'),
  );

  assert.equal(findings.length, 0);
});
