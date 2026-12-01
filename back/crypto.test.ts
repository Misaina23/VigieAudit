import assert from 'node:assert/strict';
import test from 'node:test';
import type { AuditLogEntry, UserProfile } from '@shared/types/audit';
import {
  computeAuditHash,
  decryptProof,
  encryptProof,
  signSessionToken,
  verifyAuditChain,
  verifySessionToken,
} from './crypto.ts';

process.env.AUDIT_ENCRYPTION_KEY = 'test-only-encryption-key-with-32-chars';
process.env.AUDIT_SESSION_SECRET = 'test-only-session-secret-with-32chars';

test('encryptProof does not expose plaintext and produces stable length metadata', () => {
  const plaintext = 'Autorisation réelle fournie par le propriétaire.';
  const encrypted = encryptProof(plaintext);

  assert.equal(encrypted.encryptedBlob.includes(plaintext), false);
  assert.equal(encrypted.fingerprint.startsWith('SHA256:'), true);
  assert.equal(encrypted.maskedPreview.includes(plaintext), false);
  assert.equal(decryptProof(encrypted.encryptedBlob), plaintext);
});

test('decryptProof rejects a modified authorization proof', () => {
  const encrypted = encryptProof('Autorisation réelle de test.');
  const parts = encrypted.encryptedBlob.split(':');
  const encryptedBytes = Buffer.from(parts[2]!, 'hex');
  encryptedBytes[0] = encryptedBytes[0]! ^ 1;
  parts[2] = encryptedBytes.toString('hex');
  assert.throws(() => decryptProof(parts.join(':')));
});

test('decryptProof explains when the configured key cannot authenticate a proof', () => {
  const encrypted = encryptProof('Autorisation réelle de test.');
  const configuredKey = process.env.AUDIT_ENCRYPTION_KEY;

  try {
    process.env.AUDIT_ENCRYPTION_KEY = 'different-test-encryption-key-with-32-chars';
    assert.throws(
      () => decryptProof(encrypted.encryptedBlob),
      /AUDIT_ENCRYPTION_KEY ne correspond pas à celle utilisée lors du chiffrement/,
    );
  } finally {
    if (configuredKey) process.env.AUDIT_ENCRYPTION_KEY = configuredKey;
  }
});

test('proof encryption fails closed without a persistent encryption key', () => {
  const configuredKey = process.env.AUDIT_ENCRYPTION_KEY;
  delete process.env.AUDIT_ENCRYPTION_KEY;
  assert.throws(() => encryptProof('Autorisation réelle de test.'), /AUDIT_ENCRYPTION_KEY/);
  if (configuredKey) process.env.AUDIT_ENCRYPTION_KEY = configuredKey;
});

test('session tokens round-trip through HMAC verification', () => {
  const user: UserProfile = {
    id: 'usr-real-test',
    name: 'Utilisateur réel',
    email: 'real@example.invalid',
    role: 'consultant',
    organization: 'Test local',
  };
  const token = signSessionToken(user);
  const verified = verifySessionToken(token);

  assert.deepEqual(verified, user);
  assert.equal(verifySessionToken(`${token}-tampered`), null);
});

test('audit hash chain detects modification', () => {
  const genesis = 'GENESIS_00000000000000000000000000000000';
  const base = {
    seq: 1,
    id: 'LOG-REAL-TEST',
    timestamp: '2026-11-29T10:00:00.000Z',
    actorName: 'Utilisateur réel',
    actorRole: 'consultant' as const,
    action: 'RAW_RESULTS_IMPORTED',
    missionId: 'msn-real-test',
    target: 'https://approved.example.org',
    authorizationRef: 'AUT-REAL-TEST',
    details: 'Résultat réel importé depuis un scanner.',
  };
  const hash = computeAuditHash(genesis, base);
  const entry: AuditLogEntry = { ...base, prevHash: genesis, hash };

  assert.equal(verifyAuditChain([entry]).valid, true);
  entry.details = 'Contenu altéré';
  assert.equal(verifyAuditChain([entry]).valid, false);
});
