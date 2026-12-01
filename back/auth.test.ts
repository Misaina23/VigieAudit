import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after, before } from 'node:test';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigieaudit-auth-test-'));
process.env.AUDIT_DATA_DIR = tempDir;
process.env.AUDIT_ENCRYPTION_KEY = 'test-only-encryption-key-with-32-chars';
process.env.AUDIT_SESSION_SECRET = 'test-only-session-secret-with-32chars';
process.env.ADMIN_SETUP_PASSCODE = 'SETUP-TEST-1234';

let authMod: typeof import('./auth.ts');
let storeMod: typeof import('./store.ts');

before(async () => {
  storeMod = await import('./store.ts');
  authMod = await import('./auth.ts');
});

after(() => {
  storeMod?.closeStore();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('bootstrap, user suspension, password change, and rate limiting work end-to-end with SQLite', () => {
  assert.equal(authMod.getAuthStatus().requiresSetup, true);

  const adminSession = authMod.setupInitialAdmin({
    name: 'Admin Principal',
    email: 'admin@test.local',
    organization: 'SecLab',
    password: 'StrongPassword#1',
  });
  assert.equal(adminSession.user.role, 'admin');
  assert.equal(authMod.getAuthStatus().requiresSetup, false);

  const consultant = authMod.createManagedUser({
    name: 'Consultant Un',
    email: 'consultant@test.local',
    organization: 'SecLab',
    role: 'consultant',
    password: 'ConsultantPassword#1',
  });
  assert.equal(consultant.active, true);

  // Self-service password change
  authMod.changeOwnPassword(consultant.id, 'ConsultantPassword#1', 'NewConsultantPass#2');
  const loginOk = authMod.authenticateUser('consultant@test.local', 'NewConsultantPass#2');
  assert.equal(loginOk.user.id, consultant.id);

  // Admin suspends consultant -> login blocked and active check false
  const suspended = authMod.updateManagedUser(consultant.id, { active: false }, adminSession.user.id);
  assert.equal(suspended.active, false);
  assert.equal(authMod.isUserActiveInStore(consultant.id), false);
  assert.throws(
    () => authMod.authenticateUser('consultant@test.local', 'NewConsultantPass#2'),
    /désactivé/,
  );

  // Admin cannot suspend the last active admin
  assert.throws(
    () => authMod.updateManagedUser(adminSession.user.id, { active: false }, adminSession.user.id),
    /propre compte administrateur/,
  );

  // Rate limiting blocks after 5 failed attempts
  for (let i = 0; i < 4; i++) {
    const step = authMod.recordLoginFailure('10.0.0.1', 'brute@test.local');
    assert.equal(step.locked, false);
  }
  const fifth = authMod.recordLoginFailure('10.0.0.1', 'brute@test.local');
  assert.equal(fifth.locked, true);
  assert.equal(authMod.checkLoginRateLimit('10.0.0.1', 'brute@test.local').allowed, false);
  authMod.clearLoginFailures('10.0.0.1', 'brute@test.local');
  assert.equal(authMod.checkLoginRateLimit('10.0.0.1', 'brute@test.local').allowed, true);

  // Token revocation persists in SQLite
  storeMod.revokeTokenId('jti-test-123', Date.now() + 60_000);
  assert.equal(storeMod.isTokenRevoked('jti-test-123'), true);
  assert.equal(storeMod.isTokenRevoked('jti-other-999'), false);
});
