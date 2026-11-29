import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditChainVerification,
  AuditLogEntry,
  AuditMission,
  UserProfile,
  UserRole,
} from '../src/types/audit.ts';
import { computeAuditHash, verifyAuditChain } from './crypto.ts';

const DATA_DIR = path.resolve(process.cwd(), '.audit-data');
const STORE_FILE = path.join(DATA_DIR, 'store.json');

export const WORKSPACE_USERS: UserProfile[] = [
  {
    id: 'usr-consultant-01',
    name: 'Rindra Rakoto',
    email: 'r.rakoto@vigieaudit.mg',
    role: 'consultant',
    organization: 'VigieAudit Conseil',
  },
  {
    id: 'usr-admin-01',
    name: 'Mialy Andriana',
    email: 'm.andriana@vigieaudit.mg',
    role: 'admin',
    organization: 'VigieAudit Conseil (RSSI)',
  },
  {
    id: 'usr-client-01',
    name: 'Hery Rasoanaivo',
    email: 'h.rasoanaivo@client-entreprise.mg',
    role: 'client_readonly',
    organization: 'Client — Lecture seule',
  },
];

interface PersistedStore {
  missions: AuditMission[];
  encryptedProofVault: Record<string, string>;
  auditLogs: AuditLogEntry[];
}

function loadStore(): PersistedStore {
  try {
    if (fs.existsSync(STORE_FILE)) {
      const raw = fs.readFileSync(STORE_FILE, 'utf8');
      const parsed = JSON.parse(raw) as PersistedStore;
      if (Array.isArray(parsed.missions) && Array.isArray(parsed.auditLogs)) {
        return {
          missions: parsed.missions,
          encryptedProofVault: parsed.encryptedProofVault ?? {},
          auditLogs: parsed.auditLogs,
        };
      }
    }
  } catch {
    // Fall back to fresh store if corrupted
  }

  const initial: PersistedStore = {
    missions: [],
    encryptedProofVault: {},
    auditLogs: [],
  };
  appendLogToState(initial, {
    actorName: 'Système VigieAudit',
    actorRole: 'admin',
    action: 'LEDGER_INITIALIZED',
    target: 'audit-ledger',
    details: 'Initialisation du journal d’audit immuable à chaînage SHA-256 (append-only).',
  });
  saveStore(initial);
  return initial;
}

function saveStore(store: PersistedStore): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  fs.writeFileSync(STORE_FILE, JSON.stringify(store, null, 2), 'utf8');
}

function appendLogToState(
  store: PersistedStore,
  input: {
    actorName: string;
    actorRole: UserRole;
    action: string;
    missionId?: string;
    target: string;
    authorizationRef?: string;
    details: string;
  },
): AuditLogEntry {
  const seq = store.auditLogs.length + 1;
  const prevHash =
    store.auditLogs.length > 0
      ? store.auditLogs[store.auditLogs.length - 1].hash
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
  store.auditLogs.push(fullEntry);
  return fullEntry;
}

const state: PersistedStore = loadStore();

export function listMissions(): AuditMission[] {
  return [...state.missions].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function getMissionById(id: string): AuditMission | undefined {
  return state.missions.find((m) => m.id === id);
}

export function createMissionRecord(
  mission: AuditMission,
  encryptedProofBlob: string,
): AuditMission {
  state.missions.push(mission);
  state.encryptedProofVault[mission.id] = encryptedProofBlob;
  saveStore(state);
  return mission;
}

export function updateMissionRecord(mission: AuditMission): AuditMission {
  const idx = state.missions.findIndex((m) => m.id === mission.id);
  if (idx >= 0) {
    state.missions[idx] = mission;
    saveStore(state);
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
  const entry = appendLogToState(state, input);
  saveStore(state);
  return entry;
}

export function getAuditLogs(): AuditLogEntry[] {
  return [...state.auditLogs].reverse();
}

export function verifyLedgerIntegrity(): AuditChainVerification {
  return verifyAuditChain(state.auditLogs);
}
