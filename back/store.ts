import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import type {
  AuditChainVerification,
  AuditLogEntry,
  AuditMission,
  UserProfile,
  UserRole,
} from '@shared/types/audit';
import { computeAuditHash, verifyAuditChain } from './crypto.ts';
import { canAccessMission } from './missionAccess.ts';

const DATA_DIR = process.env.AUDIT_DATA_DIR?.trim()
  || path.join(path.dirname(fileURLToPath(import.meta.url)), '.audit-data');
const LEGACY_STORE_FILE = path.join(DATA_DIR, 'store.json');
const DB_FILE = path.join(DATA_DIR, 'vigieaudit.db');

export interface StoredUserRecord {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  organization: string;
  passwordHash: string;
  passwordSalt: string;
  createdAt: string;
  active: boolean;
}

interface LegacyPersistedStore {
  missions?: AuditMission[];
  encryptedProofVault?: Record<string, string>;
  auditLogs?: AuditLogEntry[];
  users?: Array<Partial<StoredUserRecord>>;
}

function initDatabase(): DatabaseSync {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new DatabaseSync(DB_FILE);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      role TEXT NOT NULL,
      organization TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      created_at TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS revoked_tokens (
      jti TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS missions (
      id TEXT PRIMARY KEY,
      ref_mission TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      payload_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS proof_vault (
      mission_id TEXT PRIMARY KEY,
      encrypted_blob TEXT NOT NULL,
      attachment_blob TEXT,
      FOREIGN KEY (mission_id) REFERENCES missions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      seq INTEGER PRIMARY KEY,
      id TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      actor_role TEXT NOT NULL,
      action TEXT NOT NULL,
      mission_id TEXT,
      target TEXT NOT NULL,
      authorization_ref TEXT,
      details TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      hash TEXT NOT NULL
    );
  `);

  migrateLegacyStoreIfEmpty(db);
  return db;
}

function migrateLegacyStoreIfEmpty(db: DatabaseSync): void {
  const missionCount = (db.prepare('SELECT COUNT(*) AS cnt FROM missions').get() as { cnt: number }).cnt;
  const userCount = (db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number }).cnt;
  const logCount = (db.prepare('SELECT COUNT(*) AS cnt FROM audit_logs').get() as { cnt: number }).cnt;

  if (missionCount > 0 || userCount > 0 || logCount > 0) return;
  if (!fs.existsSync(LEGACY_STORE_FILE)) return;

  try {
    const raw = fs.readFileSync(LEGACY_STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as LegacyPersistedStore;

    db.exec('BEGIN IMMEDIATE');
    try {
      const insertUser = db.prepare(`
        INSERT OR IGNORE INTO users (id, name, email, role, organization, password_hash, password_salt, created_at, active)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const u of parsed.users ?? []) {
        if (!u.id || !u.email || !u.passwordHash || !u.passwordSalt) continue;
        insertUser.run(
          u.id,
          u.name || 'Utilisateur',
          u.email.trim().toLowerCase(),
          u.role || 'consultant',
          u.organization || 'VigieAudit',
          u.passwordHash,
          u.passwordSalt,
          u.createdAt || new Date().toISOString(),
          u.active === false ? 0 : 1,
        );
      }

      const insertMission = db.prepare(`
        INSERT OR IGNORE INTO missions (id, ref_mission, updated_at, payload_json)
        VALUES (?, ?, ?, ?)
      `);
      const insertProof = db.prepare(`
        INSERT OR IGNORE INTO proof_vault (mission_id, encrypted_blob, attachment_blob)
        VALUES (?, ?, NULL)
      `);
      for (const m of parsed.missions ?? []) {
        if (!m?.id) continue;
        insertMission.run(m.id, m.refMission || m.id, m.updatedAt || new Date().toISOString(), JSON.stringify(m));
        const blob = parsed.encryptedProofVault?.[m.id];
        if (blob) {
          insertProof.run(m.id, blob);
        }
      }

      const insertLog = db.prepare(`
        INSERT OR IGNORE INTO audit_logs (
          seq, id, timestamp, actor_name, actor_role, action, mission_id, target, authorization_ref, details, prev_hash, hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const entry of parsed.auditLogs ?? []) {
        insertLog.run(
          entry.seq,
          entry.id,
          entry.timestamp,
          entry.actorName,
          entry.actorRole,
          entry.action,
          entry.missionId ?? null,
          entry.target,
          entry.authorizationRef ?? null,
          entry.details,
          entry.prevHash,
          entry.hash,
        );
      }

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      console.warn('[VigieAudit] Échec de migration store.json -> SQLite :', err);
    }
  } catch {
    // Ignore malformed legacy store file
  }
}

const db = initDatabase();

export function closeStore(): void {
  try {
    db.close();
  } catch {
    // ignore double-close errors during test teardown
  }
}

function rowToUser(row: Record<string, unknown>): StoredUserRecord {
  return {
    id: String(row.id),
    name: String(row.name),
    email: String(row.email),
    role: String(row.role) as UserRole,
    organization: String(row.organization),
    passwordHash: String(row.password_hash),
    passwordSalt: String(row.password_salt),
    createdAt: String(row.created_at),
    active: Number(row.active) !== 0,
  };
}

function rowToAuditEntry(row: Record<string, unknown>): AuditLogEntry {
  return {
    seq: Number(row.seq),
    id: String(row.id),
    timestamp: String(row.timestamp),
    actorName: String(row.actor_name),
    actorRole: String(row.actor_role) as UserRole,
    action: String(row.action),
    ...(row.mission_id ? { missionId: String(row.mission_id) } : {}),
    target: String(row.target),
    ...(row.authorization_ref ? { authorizationRef: String(row.authorization_ref) } : {}),
    details: String(row.details),
    prevHash: String(row.prev_hash),
    hash: String(row.hash),
  };
}

export function listMissions(): AuditMission[] {
  const rows = db
    .prepare('SELECT payload_json FROM missions ORDER BY updated_at DESC')
    .all() as Array<{ payload_json: string }>;
  return rows.map((row) => JSON.parse(row.payload_json) as AuditMission);
}

export function listMissionsForUser(user: UserProfile): AuditMission[] {
  return listMissions().filter((mission) => canAccessMission(mission, user));
}

export function getMissionById(id: string): AuditMission | undefined {
  const row = db
    .prepare('SELECT payload_json FROM missions WHERE id = ?')
    .get(id) as { payload_json: string } | undefined;
  return row ? (JSON.parse(row.payload_json) as AuditMission) : undefined;
}

export function getMissionByIdForUser(id: string, user: UserProfile): AuditMission | undefined {
  const mission = getMissionById(id);
  return mission && canAccessMission(mission, user) ? mission : undefined;
}

export function getEncryptedProofBlob(missionId: string): string | undefined {
  const row = db
    .prepare('SELECT encrypted_blob FROM proof_vault WHERE mission_id = ?')
    .get(missionId) as { encrypted_blob: string } | undefined;
  return row?.encrypted_blob;
}

export function getEncryptedProofAttachmentBlob(missionId: string): string | undefined {
  const row = db
    .prepare('SELECT attachment_blob FROM proof_vault WHERE mission_id = ?')
    .get(missionId) as { attachment_blob: string | null } | undefined;
  return row?.attachment_blob ?? undefined;
}

export function createMissionRecord(
  mission: AuditMission,
  encryptedProofBlob: string,
  encryptedAttachmentBlob?: string,
): AuditMission {
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      'INSERT INTO missions (id, ref_mission, updated_at, payload_json) VALUES (?, ?, ?, ?)',
    ).run(mission.id, mission.refMission, mission.updatedAt, JSON.stringify(mission));

    db.prepare(
      'INSERT INTO proof_vault (mission_id, encrypted_blob, attachment_blob) VALUES (?, ?, ?)',
    ).run(mission.id, encryptedProofBlob, encryptedAttachmentBlob ?? null);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  return mission;
}

export function updateMissionRecord(mission: AuditMission): AuditMission {
  db.prepare(
    'UPDATE missions SET ref_mission = ?, updated_at = ?, payload_json = ? WHERE id = ?',
  ).run(mission.refMission, mission.updatedAt, JSON.stringify(mission), mission.id);
  return mission;
}

export function updateMissionAuthorization(
  mission: AuditMission,
  encryptedProofBlob: string,
  encryptedAttachmentBlob?: string | null,
): AuditMission {
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      'UPDATE missions SET ref_mission = ?, updated_at = ?, payload_json = ? WHERE id = ?',
    ).run(mission.refMission, mission.updatedAt, JSON.stringify(mission), mission.id);

    if (encryptedAttachmentBlob === undefined) {
      db.prepare(`
        INSERT INTO proof_vault (mission_id, encrypted_blob, attachment_blob)
        VALUES (?, ?, NULL)
        ON CONFLICT(mission_id) DO UPDATE SET encrypted_blob = excluded.encrypted_blob
      `).run(mission.id, encryptedProofBlob);
    } else {
      db.prepare(`
        INSERT INTO proof_vault (mission_id, encrypted_blob, attachment_blob)
        VALUES (?, ?, ?)
        ON CONFLICT(mission_id) DO UPDATE SET
          encrypted_blob = excluded.encrypted_blob,
          attachment_blob = excluded.attachment_blob
      `).run(mission.id, encryptedProofBlob, encryptedAttachmentBlob);
    }

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  return mission;
}

export function appendAuditLog(input: {
  actorName: string;
  actorRole: UserRole;
  action: string;
  missionId?: string;
  target: string;
  authorizationRef?: string;
  details: string;
}): AuditLogEntry {
  db.exec('BEGIN IMMEDIATE');
  try {
    const lastRow = db
      .prepare('SELECT seq, hash FROM audit_logs ORDER BY seq DESC LIMIT 1')
      .get() as { seq: number; hash: string } | undefined;

    const seq = lastRow ? Number(lastRow.seq) + 1 : 1;
    const prevHash = lastRow
      ? String(lastRow.hash)
      : 'GENESIS_00000000000000000000000000000000';

    const baseEntry: Omit<AuditLogEntry, 'hash' | 'prevHash'> = {
      seq,
      id: `LOG-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      timestamp: new Date().toISOString(),
      actorName: input.actorName,
      actorRole: input.actorRole,
      action: input.action,
      missionId: input.missionId,
      target: input.target,
      authorizationRef: input.authorizationRef,
      details: input.details,
    };

    const hash = computeAuditHash(prevHash, baseEntry);
    const fullEntry: AuditLogEntry = {
      ...baseEntry,
      prevHash,
      hash,
    };

    db.prepare(`
      INSERT INTO audit_logs (
        seq, id, timestamp, actor_name, actor_role, action, mission_id, target, authorization_ref, details, prev_hash, hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      fullEntry.seq,
      fullEntry.id,
      fullEntry.timestamp,
      fullEntry.actorName,
      fullEntry.actorRole,
      fullEntry.action,
      fullEntry.missionId ?? null,
      fullEntry.target,
      fullEntry.authorizationRef ?? null,
      fullEntry.details,
      fullEntry.prevHash,
      fullEntry.hash,
    );

    db.exec('COMMIT');
    return fullEntry;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function getAuditLogs(): AuditLogEntry[] {
  const rows = db
    .prepare('SELECT * FROM audit_logs ORDER BY seq DESC')
    .all() as Array<Record<string, unknown>>;
  return rows.map(rowToAuditEntry);
}

export function verifyLedgerIntegrity(): AuditChainVerification {
  const rows = db
    .prepare('SELECT * FROM audit_logs ORDER BY seq ASC')
    .all() as Array<Record<string, unknown>>;
  return verifyAuditChain(rows.map(rowToAuditEntry));
}

export function listStoredUsers(): StoredUserRecord[] {
  const rows = db
    .prepare('SELECT * FROM users ORDER BY created_at DESC')
    .all() as Array<Record<string, unknown>>;
  return rows.map(rowToUser);
}

export function findStoredUserByEmail(email: string): StoredUserRecord | undefined {
  const normalized = email.trim().toLowerCase();
  const row = db
    .prepare('SELECT * FROM users WHERE LOWER(email) = ?')
    .get(normalized) as Record<string, unknown> | undefined;
  return row ? rowToUser(row) : undefined;
}

export function findStoredUserById(id: string): StoredUserRecord | undefined {
  const row = db
    .prepare('SELECT * FROM users WHERE id = ?')
    .get(id) as Record<string, unknown> | undefined;
  return row ? rowToUser(row) : undefined;
}

export function hasAnyAdminUser(): boolean {
  const row = db
    .prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND active = 1")
    .get() as { cnt: number };
  return row.cnt > 0;
}

export function countActiveAdmins(): number {
  const row = db
    .prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND active = 1")
    .get() as { cnt: number };
  return row.cnt;
}

export function createStoredUser(user: StoredUserRecord): StoredUserRecord {
  db.prepare(`
    INSERT INTO users (id, name, email, role, organization, password_hash, password_salt, created_at, active)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    user.id,
    user.name,
    user.email.trim().toLowerCase(),
    user.role,
    user.organization,
    user.passwordHash,
    user.passwordSalt,
    user.createdAt,
    user.active ? 1 : 0,
  );
  return user;
}

export function updateStoredUser(user: StoredUserRecord): StoredUserRecord {
  db.prepare(`
    UPDATE users
    SET name = ?, role = ?, organization = ?, password_hash = ?, password_salt = ?, active = ?
    WHERE id = ?
  `).run(
    user.name,
    user.role,
    user.organization,
    user.passwordHash,
    user.passwordSalt,
    user.active ? 1 : 0,
    user.id,
  );
  return user;
}

export function revokeTokenId(jti: string, expiresAt: number): void {
  if (!jti) return;
  db.prepare('DELETE FROM revoked_tokens WHERE expires_at < ?').run(Date.now());
  db.prepare(
    'INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)',
  ).run(jti, expiresAt);
}

export function isTokenRevoked(jti: string): boolean {
  if (!jti) return false;
  const row = db
    .prepare('SELECT jti FROM revoked_tokens WHERE jti = ?')
    .get(jti) as { jti: string } | undefined;
  return Boolean(row);
}
