import assert from 'node:assert/strict';
import test from 'node:test';
import { validateFindingsAgainstScope, validateTargetScope } from './scopeValidator.ts';

test('rejects malformed target URLs', async () => {
  const result = await validateTargetScope('not-a-url', ['example.org'], []);
  assert.equal(result.valid, false);
  assert.match(result.reason, /URL cible invalide/);
});

test('rejects loopback and private targets', async () => {
  const loopback = await validateTargetScope('http://localhost/admin', ['localhost'], []);
  assert.equal(loopback.valid, false);
  assert.match(loopback.reason, /boucle locale bloqué|Hôte interne/);

  const privateIp = await validateTargetScope('https://192.168.1.20', ['192.168.1.20'], []);
  assert.equal(privateIp.valid, false);
  assert.match(privateIp.reason, /privée|réservée|SAV/);

  const mappedLoopback = await validateTargetScope(
    'https://[::ffff:7f00:1]',
    ['::ffff:7f00:1'],
    [],
  );
  assert.equal(mappedLoopback.valid, false);
});

test('rejects credentials embedded in target URLs', async () => {
  const result = await validateTargetScope(
    'https://user:password@approved.example.org',
    ['approved.example.org'],
    [],
  );
  assert.equal(result.valid, false);
  assert.match(result.reason, /identifiants intégrés/);
});

test('rejects targets outside authorized domains', async () => {
  const result = await validateTargetScope(
    'https://outside.example.org',
    ['approved.example.org'],
    [],
  );
  assert.equal(result.valid, false);
  assert.match(result.reason, /aucun domaine autorisé/);
});

test('rejects explicitly excluded paths', async () => {
  const result = await validateTargetScope(
    'https://approved.example.org/admin/users',
    ['approved.example.org'],
    ['/admin'],
  );
  assert.equal(result.valid, false);
  assert.match(result.reason, /exclusion explicite/);
});

test('fails closed when the authorized hostname does not resolve', async () => {
  const result = await validateTargetScope(
    'https://no-such-host.vigieaudit-test.invalid',
    ['no-such-host.vigieaudit-test.invalid'],
    [],
  );
  assert.equal(result.valid, false);
  assert.match(result.reason, /aucune adresse DNS publique vérifiable/);
});

test('validateFindingsAgainstScope allows in-scope findings and blocks external or excluded targets', () => {
  const allowed = validateFindingsAgainstScope(
    [{ portOrPath: 'https://app.example.org/api/v1' }],
    ['*.example.org'],
    ['/admin'],
  );
  assert.equal(allowed.valid, true);

  const outsideHost = validateFindingsAgainstScope(
    [{ portOrPath: 'https://evil.other.com/login' }],
    ['*.example.org'],
    [],
  );
  assert.equal(outsideHost.valid, false);
  assert.deepEqual(outsideHost.blockedTargets, ['https://evil.other.com/login']);

  const excludedLoc = validateFindingsAgainstScope(
    [{ portOrPath: '/ok', affectedLocations: ['https://app.example.org/admin/panel'] }],
    ['*.example.org'],
    ['/admin'],
  );
  assert.equal(excludedLoc.valid, false);
});

