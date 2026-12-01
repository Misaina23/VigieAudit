import crypto from 'node:crypto';
import type { AuditChainVerification, AuditLogEntry, UserProfile } from '@shared/types/audit';

function getEncryptionKey(): Buffer {
  const configuredKey = process.env.AUDIT_ENCRYPTION_KEY?.trim();
  if (!configuredKey || configuredKey.length < 32) {
    throw new Error('AUDIT_ENCRYPTION_KEY doit être configurée avec au moins 32 caractères.');
  }
  return crypto.createHash('sha256').update(configuredKey).digest();
}

function getSessionSecret(): Buffer {
  const configuredSecret = process.env.AUDIT_SESSION_SECRET?.trim();
  if (!configuredSecret || configuredSecret.length < 32) {
    throw new Error('AUDIT_SESSION_SECRET doit être configurée avec au moins 32 caractères.');
  }
  return crypto.createHash('sha256').update(configuredSecret).digest();
}

export function assertSecuritySecretsConfigured(): void {
  getEncryptionKey();
  getSessionSecret();
}

export interface EncryptedProof {
  encryptedBlob: string;
  fingerprint: string;
  maskedPreview: string;
}

export function encryptProof(plaintext: string): EncryptedProof {
  const normalized = plaintext.trim();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(normalized, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const encryptedBlob = [
    iv.toString('hex'),
    authTag.toString('hex'),
    encrypted.toString('hex'),
  ].join(':');

  const fingerprint = crypto
    .createHash('sha256')
    .update(normalized)
    .digest('hex')
    .slice(0, 16)
    .toUpperCase();

  const previewClean = normalized.replace(/\s+/g, ' ');
  const maskedPreview =
    previewClean.length > 72
      ? `${previewClean.slice(0, 48)}… [chiffré AES-256-GCM · empreinte ${fingerprint}]`
      : `${previewClean.slice(0, 28)}… [chiffré AES-256-GCM · empreinte ${fingerprint}]`;

  return {
    encryptedBlob,
    fingerprint: `SHA256:${fingerprint}`,
    maskedPreview,
  };
}

export function decryptProof(encryptedBlob: string): string {
  const [ivHex, authTagHex, encryptedHex] = encryptedBlob.split(':');
  if (!ivHex || !authTagHex || !encryptedHex) {
    throw new Error('Preuve chiffrée invalide.');
  }

  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      getEncryptionKey(),
      Buffer.from(ivHex, 'hex'),
    );
    decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
    return Buffer.concat([
      decipher.update(Buffer.from(encryptedHex, 'hex')),
      decipher.final(),
    ]).toString('utf8');
  } catch (error) {
    if (error instanceof Error && error.message === 'Unsupported state or unable to authenticate data') {
      throw new Error(
        'La preuve ne peut pas être authentifiée. La clé AUDIT_ENCRYPTION_KEY ne correspond pas à celle utilisée lors du chiffrement, ou la preuve a été altérée.',
      );
    }
    throw error;
  }
}

export function signSessionToken(user: UserProfile): string {
  const payload = {
    sub: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    organization: user.organization,
    iat: Date.now(),
    exp: Date.now() + 1000 * 60 * 60 * 12,
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string): UserProfile | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encoded)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      sub: string;
      name: string;
      email: string;
      role: UserProfile['role'];
      organization: string;
      exp: number;
    };
    if (!parsed.exp || Date.now() > parsed.exp) return null;
    return {
      id: parsed.sub,
      name: parsed.name,
      email: parsed.email,
      role: parsed.role,
      organization: parsed.organization,
    };
  } catch {
    return null;
  }
}

export function computeAuditHash(
  prevHash: string,
  entry: Omit<AuditLogEntry, 'hash' | 'prevHash'>,
): string {
  const canonical = JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    timestamp: entry.timestamp,
    actorName: entry.actorName,
    actorRole: entry.actorRole,
    action: entry.action,
    missionId: entry.missionId ?? '',
    target: entry.target,
    authorizationRef: entry.authorizationRef ?? '',
    details: entry.details,
    prevHash,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function verifyAuditChain(entries: AuditLogEntry[]): AuditChainVerification {
  let expectedPrevHash = 'GENESIS_00000000000000000000000000000000';
  for (const entry of entries) {
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        latestHash: entries[entries.length - 1]?.hash ?? expectedPrevHash,
        verifiedAt: new Date().toISOString(),
      };
    }
    const recomputed = computeAuditHash(entry.prevHash, {
      seq: entry.seq,
      id: entry.id,
      timestamp: entry.timestamp,
      actorName: entry.actorName,
      actorRole: entry.actorRole,
      action: entry.action,
      missionId: entry.missionId,
      target: entry.target,
      authorizationRef: entry.authorizationRef,
      details: entry.details,
    });
    if (recomputed !== entry.hash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        latestHash: entries[entries.length - 1]?.hash ?? expectedPrevHash,
        verifiedAt: new Date().toISOString(),
      };
    }
    expectedPrevHash = entry.hash;
  }
  return {
    valid: true,
    totalEntries: entries.length,
    latestHash: expectedPrevHash,
    verifiedAt: new Date().toISOString(),
  };
}
