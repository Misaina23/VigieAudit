import assert from 'node:assert/strict';
import test from 'node:test';
import { validateTargetScope } from './scopeValidator.ts';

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
