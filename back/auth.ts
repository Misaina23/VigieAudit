import crypto from 'node:crypto';
import type {
  AuthStatusResponse,
  DirectoryUserSummary,
  ManagedUserSummary,
  UserProfile,
  UserRole,
  UserSession,
} from '@shared/types/audit';
import { signSessionToken } from './crypto.ts';
import {
  countActiveAdmins,
  createStoredUser,
  findStoredUserByEmail,
  findStoredUserById,
  hasAnyAdminUser,
  listStoredUsers,
  updateStoredUser,
  type StoredUserRecord,
} from './store.ts';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// In-memory brute-force protection for authentication attempts
const MAX_FAILED_ATTEMPTS = 5;
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const LOCKOUT_MS = 15 * 60 * 1000;

interface RateLimitBucket {
  failures: number[];
  lockedUntil?: number;
}

const loginBuckets = new Map<string, RateLimitBucket>();

function rateLimitKey(ip: string, email: string): string {
  return `${ip.trim() || 'unknown'}::${email.trim().toLowerCase()}`;
}

export function checkLoginRateLimit(ip: string, email: string): { allowed: boolean; retryAfterSeconds?: number } {
  const key = rateLimitKey(ip, email);
  const bucket = loginBuckets.get(key);
  if (!bucket) return { allowed: true };

  const now = Date.now();
  if (bucket.lockedUntil && now < bucket.lockedUntil) {
    return {
      allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((bucket.lockedUntil - now) / 1000)),
    };
  }
  if (bucket.lockedUntil && now >= bucket.lockedUntil) {
    loginBuckets.delete(key);
    return { allowed: true };
  }
  return { allowed: true };
}

export function recordLoginFailure(ip: string, email: string): { locked: boolean; retryAfterSeconds?: number } {
  const key = rateLimitKey(ip, email);
  const now = Date.now();
  const bucket = loginBuckets.get(key) ?? { failures: [] };
  bucket.failures = bucket.failures.filter((ts) => now - ts < ATTEMPT_WINDOW_MS);
  bucket.failures.push(now);

  if (bucket.failures.length >= MAX_FAILED_ATTEMPTS) {
    bucket.lockedUntil = now + LOCKOUT_MS;
    loginBuckets.set(key, bucket);
    return { locked: true, retryAfterSeconds: Math.ceil(LOCKOUT_MS / 1000) };
  }
  loginBuckets.set(key, bucket);
  return { locked: false };
}

export function clearLoginFailures(ip: string, email: string): void {
  loginBuckets.delete(rateLimitKey(ip, email));
}

export function hashPassword(password: string): { hash: string; salt: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, expectedHash: string, salt: string): boolean {
  if (!password || !expectedHash || !salt) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function timingSafeStringMatch(left: string, right: string): boolean {
  const leftDigest = crypto.createHash('sha256').update(left).digest();
  const rightDigest = crypto.createHash('sha256').update(right).digest();
  return crypto.timingSafeEqual(leftDigest, rightDigest);
}

function toUserProfile(record: StoredUserRecord): UserProfile {
  return {
    id: record.id,
    name: record.name,
    email: record.email,
    role: record.role,
    organization: record.organization,
  };
}

function validatePasswordStrength(password: unknown): string {
  const str = typeof password === 'string' ? password : '';
  if (str.length < 8 || str.length > 128) {
    throw new Error('Le mot de passe doit contenir entre 8 et 128 caractères.');
  }
  return str;
}

function normalizeAndValidateAccountInput(input: {
  name?: unknown;
  email?: unknown;
  organization?: unknown;
  password?: unknown;
}): { name: string; email: string; organization: string; password: string } {
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
  const organization = typeof input.organization === 'string' ? input.organization.trim() : '';
  const password = validatePasswordStrength(input.password);

  if (name.length < 2 || name.length > 120) {
    throw new Error('Le nom complet doit contenir entre 2 et 120 caractères.');
  }
  if (!EMAIL_REGEX.test(email) || email.length > 180) {
    throw new Error('Adresse e-mail professionnelle invalide.');
  }
  if (organization.length < 2 || organization.length > 160) {
    throw new Error('L’organisation doit contenir entre 2 et 160 caractères.');
  }

  return { name, email, organization, password };
}

export function getAuthStatus(): AuthStatusResponse {
  const hasEnvAdminPasscode = Boolean(process.env.VIGIEAUDIT_ADMIN_PASSCODE?.trim());
  const requiresSetup = !hasEnvAdminPasscode && !hasAnyAdminUser();
  return { requiresSetup, hasEnvAdminPasscode };
}

export function setupInitialAdmin(input: {
  name?: unknown;
  email?: unknown;
  organization?: unknown;
  password?: unknown;
}): UserSession {
  if (!getAuthStatus().requiresSetup) {
    const err = new Error('Le compte administrateur initial est déjà configuré.');
    (err as Error & { statusCode?: number }).statusCode = 409;
    throw err;
  }

  const validated = normalizeAndValidateAccountInput(input);
  if (findStoredUserByEmail(validated.email)) {
    const err = new Error('Un compte existe déjà pour cette adresse e-mail.');
    (err as Error & { statusCode?: number }).statusCode = 409;
    throw err;
  }

  const { hash, salt } = hashPassword(validated.password);
  const record: StoredUserRecord = {
    id: `usr-${crypto.randomUUID().slice(0, 8)}`,
    name: validated.name,
    email: validated.email,
    role: 'admin',
    organization: validated.organization,
    passwordHash: hash,
    passwordSalt: salt,
    createdAt: new Date().toISOString(),
    active: true,
  };

  createStoredUser(record);
  const user = toUserProfile(record);
  return { token: signSessionToken(user), user };
}

export function authenticateUser(emailRaw: unknown, passwordRaw: unknown): UserSession {
  const email = typeof emailRaw === 'string' ? emailRaw.trim().toLowerCase() : '';
  const password = typeof passwordRaw === 'string' ? passwordRaw : '';

  if (!EMAIL_REGEX.test(email) || !password) {
    throw new Error('Identifiants invalides.');
  }

  const envPasscode = process.env.VIGIEAUDIT_ADMIN_PASSCODE?.trim();
  const existing = findStoredUserByEmail(email);

  if (envPasscode && timingSafeStringMatch(password, envPasscode)) {
    if (existing && existing.role === 'admin' && existing.active) {
      const user = toUserProfile(existing);
      return { token: signSessionToken(user), user };
    }
    if (!existing && !hasAnyAdminUser()) {
      const user: UserProfile = {
        id: 'usr-admin-env',
        name: 'Administrateur VigieAudit',
        email,
        role: 'admin',
        organization: 'VigieAudit',
      };
      return { token: signSessionToken(user), user };
    }
  }

  if (!existing || !verifyPassword(password, existing.passwordHash, existing.passwordSalt)) {
    throw new Error('E-mail ou mot de passe incorrect.');
  }

  if (!existing.active) {
    const err = new Error('Ce compte utilisateur est désactivé. Contactez un administrateur.');
    (err as Error & { statusCode?: number }).statusCode = 403;
    throw err;
  }

  const user = toUserProfile(existing);
  return { token: signSessionToken(user), user };
}

export function isUserActiveInStore(userId: string): boolean {
  if (userId === 'usr-admin-env') return true;
  const user = findStoredUserById(userId);
  return Boolean(user && user.active);
}

export function listPublicUsers(): ManagedUserSummary[] {
  return listStoredUsers()
    .map((u) => ({
      ...toUserProfile(u),
      createdAt: u.createdAt,
      active: u.active,
    }))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function listDirectoryUsers(): DirectoryUserSummary[] {
  return listStoredUsers()
    .filter((u) => u.active)
    .map((u) => ({
      id: u.id,
      name: u.name,
      role: u.role,
      organization: u.organization,
      active: u.active,
    }));
}

export function createManagedUser(input: {
  name?: unknown;
  email?: unknown;
  organization?: unknown;
  role?: unknown;
  password?: unknown;
}): ManagedUserSummary {
  const validated = normalizeAndValidateAccountInput(input);
  const role: UserRole | null =
    input.role === 'admin' || input.role === 'consultant' || input.role === 'client_readonly'
      ? input.role
      : null;

  if (!role) {
    throw new Error('Rôle utilisateur invalide.');
  }

  if (findStoredUserByEmail(validated.email)) {
    const err = new Error('Un compte existe déjà pour cette adresse e-mail.');
    (err as Error & { statusCode?: number }).statusCode = 409;
    throw err;
  }

  const { hash, salt } = hashPassword(validated.password);
  const record: StoredUserRecord = {
    id: `usr-${crypto.randomUUID().slice(0, 8)}`,
    name: validated.name,
    email: validated.email,
    role,
    organization: validated.organization,
    passwordHash: hash,
    passwordSalt: salt,
    createdAt: new Date().toISOString(),
    active: true,
  };

  createStoredUser(record);
  return {
    ...toUserProfile(record),
    createdAt: record.createdAt,
    active: record.active,
  };
}

export function updateManagedUser(
  targetUserId: string,
  patch: {
    role?: unknown;
    active?: unknown;
    newPassword?: unknown;
  },
  actorId: string,
): ManagedUserSummary {
  const existing = findStoredUserById(targetUserId);
  if (!existing) {
    const err = new Error('Compte utilisateur introuvable.');
    (err as Error & { statusCode?: number }).statusCode = 404;
    throw err;
  }

  const nextRole: UserRole =
    patch.role === 'admin' || patch.role === 'consultant' || patch.role === 'client_readonly'
      ? patch.role
      : existing.role;
  const nextActive = typeof patch.active === 'boolean' ? patch.active : existing.active;

  if (existing.id === actorId && !nextActive) {
    throw new Error('Vous ne pouvez pas désactiver votre propre compte administrateur.');
  }
  if (existing.id === actorId && existing.role === 'admin' && nextRole !== 'admin') {
    throw new Error('Vous ne pouvez pas rétrograder votre propre rôle administrateur.');
  }

  const wasActiveAdmin = existing.role === 'admin' && existing.active;
  const willBeActiveAdmin = nextRole === 'admin' && nextActive;
  if (wasActiveAdmin && !willBeActiveAdmin && countActiveAdmins() <= 1) {
    const err = new Error('Au moins un administrateur actif doit être conservé.');
    (err as Error & { statusCode?: number }).statusCode = 409;
    throw err;
  }

  let passwordHash = existing.passwordHash;
  let passwordSalt = existing.passwordSalt;
  if (typeof patch.newPassword === 'string' && patch.newPassword.length > 0) {
    const validatedPassword = validatePasswordStrength(patch.newPassword);
    const hashed = hashPassword(validatedPassword);
    passwordHash = hashed.hash;
    passwordSalt = hashed.salt;
  }

  const updated: StoredUserRecord = {
    ...existing,
    role: nextRole,
    active: nextActive,
    passwordHash,
    passwordSalt,
  };

  updateStoredUser(updated);
  return {
    ...toUserProfile(updated),
    createdAt: updated.createdAt,
    active: updated.active,
  };
}

export function changeOwnPassword(
  userId: string,
  currentPasswordRaw: unknown,
  newPasswordRaw: unknown,
): void {
  if (userId === 'usr-admin-env') {
    throw new Error('Ce compte utilise VIGIEAUDIT_ADMIN_PASSCODE dans la configuration serveur.');
  }

  const existing = findStoredUserById(userId);
  if (!existing) {
    const err = new Error('Compte utilisateur introuvable.');
    (err as Error & { statusCode?: number }).statusCode = 404;
    throw err;
  }

  const currentPassword = typeof currentPasswordRaw === 'string' ? currentPasswordRaw : '';
  if (!verifyPassword(currentPassword, existing.passwordHash, existing.passwordSalt)) {
    const err = new Error('Le mot de passe actuel est incorrect.');
    (err as Error & { statusCode?: number }).statusCode = 401;
    throw err;
  }

  const newPassword = validatePasswordStrength(newPasswordRaw);
  const { hash, salt } = hashPassword(newPassword);
  updateStoredUser({
    ...existing,
    passwordHash: hash,
    passwordSalt: salt,
  });
}
