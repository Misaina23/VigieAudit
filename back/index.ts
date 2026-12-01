import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type {
  AiChatMessage,
  AuditFindingSeverity,
  AuditMission,
  AuthorizationRigor,
  FindingComment,
  FindingRemediationStatus,
  OwaspControlStatus,
  PostureSnapshot,
  RawScanFinding,
  ReadinessChecklistKey,
  ScanExecution,
  ScanProfileId,
  UserProfile,
  UserRole,
  WstgTestStatus,
} from '@shared/types/audit';
import {
  computeMissionSecurityPosture,
  OWASP_TOP10_CATALOG,
  READINESS_ITEMS,
} from '@shared/owaspCatalog';
import { computeCvssV31, parseCvssV31Vector } from '@shared/cvss';
import { WSTG_AUDIT_ITEMS } from '@shared/cyberKnowledgeBase';
import {
  isAuthorizationWindowActive,
  isAuthorizationWindowExpired,
  isAuthorizationWindowUpcoming,
  validateAuthorizationWindow,
} from '@shared/authorizationWindow';
import {
  assertSecuritySecretsConfigured,
  decryptBinaryProof,
  decryptProof,
  encryptBinaryProof,
  encryptProof,
  verifySessionTokenWithMeta,
} from './crypto.ts';
import { validateFindingsAgainstScope, validateTargetScope } from './scopeValidator.ts';
import {
  authenticateUser,
  changeOwnPassword,
  checkLoginRateLimit,
  clearLoginFailures,
  createManagedUser,
  getAuthStatus,
  isUserActiveInStore,
  listDirectoryUsers,
  listPublicUsers,
  recordLoginFailure,
  setupInitialAdmin,
  updateManagedUser,
} from './auth.ts';
import { runSafeChecks, SAFE_CHECK_PROFILES } from './safeChecks/index.ts';
import { runPassiveRecon } from './passiveRecon.ts';
import { mergeImportedFindings, parseRawToolOutput } from './reportParser.ts';
import {
  askMissionDefensiveAssistant,
  buildInterpretationSnapshot,
  interpretAuditFindingsWithAi,
} from './aiInterpreter.ts';
import { runAuditAgent } from './auditAgent.ts';
import {
  appendAuditLog,
  createMissionRecord,
  getAuditLogs,
  getEncryptedProofAttachmentBlob,
  getEncryptedProofBlob,
  getMissionById,
  getMissionByIdForUser,
  isTokenRevoked,
  listMissions,
  listMissionsForUser,
  revokeTokenId,
  updateMissionAuthorization,
  updateMissionRecord,
  verifyLedgerIntegrity,
} from './store.ts';

interface AuthenticatedRequest extends Request {
  user?: UserProfile;
  tokenMeta?: { jti: string; exp: number };
}

const activeScanControllers = new Map<string, { controller: AbortController; missionId: string }>();

function parseOptionalPdfAttachment(raw: unknown): {
  fileName: string;
  mimeType: string;
  encryptedBlob: string;
  fingerprint: string;
} | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const candidate = raw as { fileName?: unknown; mimeType?: unknown; base64Data?: unknown };
  const base64Data = typeof candidate.base64Data === 'string' ? candidate.base64Data.trim() : '';
  if (!base64Data) return undefined;

  const cleanedBase64 = base64Data.replace(/^data:application\/pdf;base64,/i, '');
  const buffer = Buffer.from(cleanedBase64, 'base64');
  if (buffer.length === 0 || buffer.length > 1_500_000) {
    throw new Error('La pièce jointe PDF doit faire au maximum 1,5 Mio.');
  }
  if (buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    throw new Error('Le fichier joint n’est pas un document PDF valide.');
  }

  const rawName = typeof candidate.fileName === 'string' ? candidate.fileName.trim() : 'autorisation.pdf';
  const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120) || 'autorisation.pdf';
  const encrypted = encryptBinaryProof(buffer);
  return {
    fileName: safeName.toLowerCase().endsWith('.pdf') ? safeName : `${safeName}.pdf`,
    mimeType: 'application/pdf',
    encryptedBlob: encrypted.encryptedBlob,
    fingerprint: encrypted.fingerprint,
  };
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentification requise (jeton Bearer manquant).' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const verified = verifySessionTokenWithMeta(token);
  if (!verified || isTokenRevoked(verified.jti) || !isUserActiveInStore(verified.user.id)) {
    res.status(401).json({ error: 'Session expirée, révoquée ou compte désactivé.' });
    return;
  }
  req.user = verified.user;
  req.tokenMeta = { jti: verified.jti, exp: verified.exp };
  next();
}

function requireRole(allowedRoles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      res.status(403).json({
        error: 'Action refusée : votre rôle actuel ne dispose pas des privilèges requis.',
      });
      return;
    }
    next();
  };
}

function requireApprovedAuthorization(
  mission: AuditMission,
  actor: UserProfile,
  action: string,
  res: Response,
): boolean {
  if (mission.authorizationReview?.status === 'approved') {
    if (isAuthorizationWindowActive(mission.authorizationStartDate, mission.authorizationEndDate)) return true;

    const hasInvalidDates = Boolean(validateAuthorizationWindow(
      mission.authorizationStartDate ?? '',
      mission.authorizationEndDate ?? '',
    ));
    const windowStatus = hasInvalidDates
      ? 'invalid'
      : isAuthorizationWindowExpired(mission.authorizationEndDate)
        ? 'expired'
        : isAuthorizationWindowUpcoming(mission.authorizationStartDate)
          ? 'not_started'
          : 'invalid';
    appendAuditLog({
      actorName: actor.name,
      actorRole: actor.role,
      action: `${action}_REJECTED_AUTHORIZATION_WINDOW`,
      missionId: mission.id,
      target: mission.targetUrl,
      authorizationRef: mission.authorizationRef,
      details: `Action refusée : fenêtre d’autorisation inactive (${windowStatus}).`,
    });
    res.status(403).json({
      error: windowStatus === 'expired'
        ? 'Autorisation expirée. Soumettez une preuve et une période de validité à jour pour examen.'
        : windowStatus === 'not_started'
          ? 'La période autorisée n’a pas encore commencé.'
          : 'Période de validité absente ou invalide. Soumettez les dates exactes indiquées sur la preuve pour examen.',
    });
    return false;
  }

  appendAuditLog({
    actorName: actor.name,
    actorRole: actor.role,
    action: `${action}_REJECTED_AUTHORIZATION_PENDING`,
    missionId: mission.id,
    target: mission.targetUrl,
    authorizationRef: mission.authorizationRef,
    details: 'Action refusée : la preuve d’autorisation n’a pas encore été validée manuellement.',
  });
  res.status(403).json({
    error: 'Action refusée : un administrateur doit examiner et valider manuellement la preuve d’autorisation.',
  });
  return false;
}

function appendPostureSnapshot(mission: AuditMission): void {
  const posture = computeMissionSecurityPosture(mission);
  const existing = mission.postureHistory ?? [];
  const last = existing[existing.length - 1];
  if (
    last &&
    last.score === posture.score &&
    last.activeFindings === posture.activeFindings &&
    last.fixedFindings === posture.fixedFindings
  ) {
    return;
  }
  const snapshot: PostureSnapshot = {
    recordedAt: new Date().toISOString(),
    score: posture.score,
    grade: posture.grade,
    activeFindings: posture.activeFindings,
    fixedFindings: posture.fixedFindings,
  };
  mission.postureHistory = [...existing.slice(-29), snapshot];
}

function ensureRuntimeSecuritySecrets(): void {
  const hasEncryptionKey = (process.env.AUDIT_ENCRYPTION_KEY?.trim().length ?? 0) >= 32;
  const hasSessionSecret = (process.env.AUDIT_SESSION_SECRET?.trim().length ?? 0) >= 32;
  if (hasEncryptionKey && hasSessionSecret) {
    return;
  }

  if (!hasSessionSecret) {
    process.env.AUDIT_SESSION_SECRET = crypto.randomBytes(32).toString('hex');
  }

  if (!hasEncryptionKey) {
    const dataDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '.audit-data');
    const secretsFile = path.join(dataDir, '.runtime-secrets.json');
    let stored: { encryptionKey?: string } = {};

    try {
      if (fs.existsSync(secretsFile)) {
        stored = JSON.parse(fs.readFileSync(secretsFile, 'utf8')) as {
          encryptionKey?: string;
        };
      }
    } catch {
      stored = {};
    }

    if (!stored.encryptionKey || stored.encryptionKey.length < 32) {
      stored.encryptionKey = crypto.randomBytes(32).toString('hex');
      try {
        if (!fs.existsSync(dataDir)) {
          fs.mkdirSync(dataDir, { recursive: true });
        }
        fs.writeFileSync(secretsFile, JSON.stringify(stored, null, 2), { mode: 0o600 });
      } catch (err) {
        console.warn('Impossible de persister la clé de chiffrement locale :', err);
      }
    }
    process.env.AUDIT_ENCRYPTION_KEY = stored.encryptionKey;
  }

  console.warn(
    '[VigieAudit] Secrets d’environnement absents — clés de secours initialisées pour cet environnement.',
  );
}

async function startServer() {
  ensureRuntimeSecuritySecrets();
  assertSecuritySecretsConfigured();
  const app = express();

  const allowedOrigins = new Set(
    (process.env.CORS_ORIGINS ?? '')
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean),
  );

  app.use((req, res, next) => {
    const origin = req.get('origin');
    if (origin && allowedOrigins.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader('Vary', 'Origin');
    }

    if (req.method === 'OPTIONS') {
      res.sendStatus(!origin || allowedOrigins.has(origin) ? 204 : 403);
      return;
    }
    next();
  });

  app.use(express.json({ limit: '4mb' }));

  // 1. Auth & Workspace Users
  app.get('/api/auth/status', (_req, res) => {
    res.json(getAuthStatus());
  });

  app.post('/api/auth/setup', (req, res) => {
    try {
      const body = req.body as {
        name?: unknown;
        email?: unknown;
        organization?: unknown;
        password?: unknown;
      };
      const session = setupInitialAdmin(body);
      appendAuditLog({
        actorName: session.user.name,
        actorRole: session.user.role,
        action: 'AUTH_ADMIN_INITIALIZED',
        target: session.user.email,
        details: 'Initialisation du premier compte administrateur VigieAudit.',
      });
      res.status(201).json(session);
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode || 400;
      res.status(status).json({
        error: err instanceof Error ? err.message : 'Impossible d’initialiser le compte administrateur.',
      });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    const body = req.body as { email?: unknown; password?: unknown };
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const attemptedEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase().slice(0, 180) : 'inconnu';

    const limitStatus = checkLoginRateLimit(clientIp, attemptedEmail);
    if (!limitStatus.allowed) {
      appendAuditLog({
        actorName: attemptedEmail || 'inconnu',
        actorRole: 'client_readonly',
        action: 'AUTH_RATE_LIMITED',
        target: attemptedEmail || 'inconnu',
        details: `Blocage temporaire anti-brute-force (${limitStatus.retryAfterSeconds}s restantes).`,
      });
      res.status(429).json({
        error: `Trop de tentatives échouées. Réessayez dans ${Math.ceil((limitStatus.retryAfterSeconds ?? 60) / 60)} minute(s).`,
      });
      return;
    }

    try {
      const session = authenticateUser(body.email, body.password);
      clearLoginFailures(clientIp, attemptedEmail);
      appendAuditLog({
        actorName: session.user.name,
        actorRole: session.user.role,
        action: 'AUTH_LOGIN_SUCCESS',
        target: session.user.email,
        details: `Connexion authentifiée (${session.user.role}).`,
      });
      res.json(session);
    } catch (err) {
      const failure = recordLoginFailure(clientIp, attemptedEmail);
      appendAuditLog({
        actorName: attemptedEmail || 'inconnu',
        actorRole: 'client_readonly',
        action: failure.locked ? 'AUTH_LOCKED_AFTER_FAILURES' : 'AUTH_LOGIN_FAILED',
        target: attemptedEmail || 'inconnu',
        details: failure.locked
          ? 'Tentative refusée : seuil d’échecs atteint, blocage temporaire activé.'
          : 'Tentative de connexion refusée (identifiants invalides).',
      });
      const status = (err as { statusCode?: number }).statusCode || 401;
      res.status(status).json({
        error: err instanceof Error ? err.message : 'E-mail ou mot de passe incorrect.',
      });
    }
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ user: req.user });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    const actor = req.user!;
    if (req.tokenMeta?.jti) {
      revokeTokenId(req.tokenMeta.jti, req.tokenMeta.exp);
    }
    appendAuditLog({
      actorName: actor.name,
      actorRole: actor.role,
      action: 'AUTH_LOGOUT',
      target: actor.email,
      details: 'Déconnexion explicite et révocation du jeton de session.',
    });
    res.json({ ok: true });
  });

  app.post('/api/auth/change-password', requireAuth, (req: AuthenticatedRequest, res) => {
    const actor = req.user!;
    const body = req.body as { currentPassword?: unknown; newPassword?: unknown };
    try {
      changeOwnPassword(actor.id, body.currentPassword, body.newPassword);
      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'AUTH_PASSWORD_CHANGED',
        target: actor.email,
        details: 'Mot de passe modifié par le titulaire du compte.',
      });
      res.json({ ok: true });
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode || 400;
      res.status(status).json({
        error: err instanceof Error ? err.message : 'Impossible de modifier le mot de passe.',
      });
    }
  });

  app.get('/api/users/directory', requireAuth, requireRole(['admin', 'consultant']), (_req, res) => {
    res.json({ users: listDirectoryUsers() });
  });

  app.get('/api/users', requireAuth, requireRole(['admin']), (_req, res) => {
    res.json({ users: listPublicUsers() });
  });

  app.post('/api/users', requireAuth, requireRole(['admin']), (req: AuthenticatedRequest, res) => {
    try {
      const actor = req.user!;
      const body = req.body as {
        name?: unknown;
        email?: unknown;
        organization?: unknown;
        role?: unknown;
        password?: unknown;
      };
      const created = createManagedUser(body);
      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'USER_ACCOUNT_CREATED',
        target: created.email,
        details: `Compte créé pour ${created.name} (${created.role} · ${created.organization}).`,
      });
      res.status(201).json({ user: created });
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode || 400;
      res.status(status).json({
        error: err instanceof Error ? err.message : 'Impossible de créer le compte utilisateur.',
      });
    }
  });

  app.patch('/api/users/:id', requireAuth, requireRole(['admin']), (req: AuthenticatedRequest, res) => {
    try {
      const actor = req.user!;
      const targetUserId = String(req.params.id);
      const body = req.body as { role?: unknown; active?: unknown; newPassword?: unknown };
      const updated = updateManagedUser(targetUserId, body, actor.id);
      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'USER_ACCOUNT_UPDATED',
        target: updated.email,
        details: `Compte mis à jour (${updated.role}, actif=${updated.active}${body.newPassword ? ', mot de passe réinitialisé' : ''}).`,
      });
      res.json({ user: updated });
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode || 400;
      res.status(status).json({
        error: err instanceof Error ? err.message : 'Impossible de mettre à jour le compte utilisateur.',
      });
    }
  });

  // 2. Scan Profiles & Tool Availability
  app.get('/api/scan-profiles', requireAuth, (_req, res) => {
    res.json({
      profiles: Object.entries(SAFE_CHECK_PROFILES).map(([id, profile]) => ({
        id: id as ScanProfileId,
        label: profile.label,
        tools: profile.modules,
        riskLevel: profile.riskLevel,
        estimatedDuration: profile.estimatedDuration,
        requiresConfirmation: true,
        defaultRateLimitRps: profile.rateLimitRps,
        maxRateLimitRps: profile.maxRateLimitRps,
        description: profile.description,
      })),
      scanExecutionAvailable: true,
    });
  });

  // 3. Missions List & Detail
  app.get('/api/missions', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ missions: listMissionsForUser(req.user!) });
  });

  app.use('/api/missions/:id', requireAuth, (req: AuthenticatedRequest, res, next) => {
    if (!req.user || !getMissionByIdForUser(String(req.params.id), req.user)) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    next();
  });

  app.get('/api/missions/:id', requireAuth, (req, res) => {
    const mission = getMissionById(String(req.params.id));
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    res.json({ mission });
  });

  // 4. Create Mission & Verify Scope + Encrypt Proof
  app.post(
    '/api/missions',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      try {
        const actor = req.user!;
        const body = req.body as {
          clientName?: string;
          consultantName?: string;
          targetUrl?: string;
          authorizedDomains?: string[];
          exclusions?: string[];
          authorizationRigor?: AuthorizationRigor;
          authorizationRef?: string;
          authorizationStartDate?: string;
          authorizationEndDate?: string;
          proofText?: string;
          proofAttachment?: unknown;
          assignedUserIds?: unknown;
        };

        const clientName = (body.clientName || '').trim();
        const consultantName = (body.consultantName || actor.name).trim();
        const targetUrl = (body.targetUrl || '').trim();
        const authorizationRef = (body.authorizationRef || '').trim();
        const authorizationStartDate = typeof body.authorizationStartDate === 'string'
          ? body.authorizationStartDate.trim()
          : '';
        const authorizationEndDate = typeof body.authorizationEndDate === 'string'
          ? body.authorizationEndDate.trim()
          : '';
        const proofText = (body.proofText || '').trim();
        const authorizationRigor: AuthorizationRigor =
          body.authorizationRigor === 'signed_document' ||
          body.authorizationRigor === 'owner_email' ||
          body.authorizationRigor === 'honor_attestation'
            ? body.authorizationRigor
            : 'signed_document';

        const authorizedDomains = Array.isArray(body.authorizedDomains)
          ? body.authorizedDomains.map((d) => d.trim()).filter(Boolean)
          : [];
        const exclusions = Array.isArray(body.exclusions)
          ? body.exclusions.map((e) => e.trim()).filter(Boolean)
          : [];
        const assignedUserIds = Array.isArray(body.assignedUserIds)
          ? [...new Set(body.assignedUserIds.filter((id): id is string => typeof id === 'string' && Boolean(id.trim())))]
          : [];

        const dateError = validateAuthorizationWindow(authorizationStartDate, authorizationEndDate);
        if (!clientName || !targetUrl || !authorizationRef || !proofText || authorizedDomains.length === 0 || dateError) {
          res.status(400).json({
            error: dateError ||
              'Tous les champs obligatoires doivent être renseignés (client, URL cible, portée autorisée, référence, période de validité et preuve d’autorisation).',
          });
          return;
        }

        let attachment: ReturnType<typeof parseOptionalPdfAttachment>;
        try {
          attachment = parseOptionalPdfAttachment(body.proofAttachment);
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Pièce jointe PDF invalide.',
          });
          return;
        }

        const scopeValidation = await validateTargetScope(targetUrl, authorizedDomains, exclusions);
        let hostname = targetUrl;
        try {
          hostname = new URL(targetUrl).hostname;
        } catch {
          // keep raw string
        }

        const encrypted = encryptProof(proofText);
        const now = new Date().toISOString();
        const missionId = `msn-${crypto.randomUUID().slice(0, 8)}`;
        const refMission = `AUD-${new Date().getFullYear()}-${String(listMissions().length + 1).padStart(3, '0')}`;

        const mission: AuditMission = {
          id: missionId,
          refMission,
          createdByUserId: actor.id,
          ...(assignedUserIds.length > 0 ? { assignedUserIds } : {}),
          clientOrganization: clientName,
          clientName,
          consultantName,
          targetUrl,
          targetHostname: hostname,
          authorizedDomains,
          exclusions,
          authorizationRigor,
          authorizationRef,
          authorizationStartDate,
          authorizationEndDate,
          proofSummary: encrypted.maskedPreview,
          proofEncryptedFingerprint: encrypted.fingerprint,
          ...(attachment
            ? {
                proofAttachmentName: attachment.fileName,
                proofAttachmentMime: attachment.mimeType,
                proofAttachmentFingerprint: attachment.fingerprint,
              }
            : {}),
          scopeValidation,
          status: scopeValidation.valid ? 'en_attente_validation' : 'bloquee',
          authorizationReview: { status: 'pending' },
          createdAt: now,
          updatedAt: now,
          scans: [],
          rawImportedFindings: [],
        };

        createMissionRecord(mission, encrypted.encryptedBlob, attachment?.encryptedBlob);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: scopeValidation.valid
            ? 'MISSION_AUTHORIZATION_PENDING_REVIEW'
            : 'MISSION_SCOPE_BLOCKED',
          missionId: mission.id,
          target: targetUrl,
          authorizationRef,
          details: `${scopeValidation.reason} · Validité UTC ${authorizationStartDate} à ${authorizationEndDate} · Preuve chiffrée (${encrypted.fingerprint})${attachment ? ` · PDF chiffré (${attachment.fingerprint})` : ''}.`,
        });

        res.status(201).json({ mission });
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Erreur interne lors de la création de mission.',
        });
      }
    },
  );

  app.patch(
    '/api/missions/:id/access',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (actor.role !== 'admin' && mission.createdByUserId !== actor.id) {
        res.status(403).json({ error: 'Seul l’administrateur ou le créateur de la mission peut modifier ses attributions.' });
        return;
      }

      const body = req.body as { assignedUserIds?: unknown };
      const assignedUserIds = Array.isArray(body.assignedUserIds)
        ? [...new Set(body.assignedUserIds.filter((id): id is string => typeof id === 'string' && Boolean(id.trim())))]
        : [];

      mission.assignedUserIds = assignedUserIds;
      mission.updatedAt = new Date().toISOString();
      updateMissionRecord(mission);
      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'MISSION_ACCESS_UPDATED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Comptes explicitement assignés mis à jour (${assignedUserIds.length} utilisateur(s)).`,
      });
      res.json({ mission });
    },
  );

  app.patch(
    '/api/missions/:id/authorization',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      if (
        mission.status !== 'bloquee' &&
        mission.status !== 'autorisation_refusee' &&
        mission.authorizationReview?.status !== 'pending' &&
        isAuthorizationWindowActive(mission.authorizationStartDate, mission.authorizationEndDate) &&
        mission.scopeValidation.valid
      ) {
        res.status(409).json({ error: 'Cette action est réservée aux missions en attente, bloquées, refusées ou dont la période autorisée est inactive.' });
        return;
      }

      if (mission.scans.some((scan) => scan.status === 'running')) {
        res.status(409).json({ error: 'La portée ne peut pas être modifiée pendant un scan.' });
        return;
      }

      const body = req.body as {
        targetUrl?: string;
        authorizedDomains?: unknown;
        exclusions?: unknown;
        authorizationRigor?: AuthorizationRigor;
        authorizationRef?: string;
        authorizationStartDate?: string;
        authorizationEndDate?: string;
        proofText?: string;
        proofAttachment?: unknown;
        confirmationText?: string;
        attestedCompliance?: boolean;
      };
      const targetUrl = typeof body.targetUrl === 'string' ? body.targetUrl.trim() : '';
      const authorizationRef =
        typeof body.authorizationRef === 'string' ? body.authorizationRef.trim() : '';
      const authorizationStartDate =
        typeof body.authorizationStartDate === 'string' ? body.authorizationStartDate.trim() : '';
      const authorizationEndDate =
        typeof body.authorizationEndDate === 'string' ? body.authorizationEndDate.trim() : '';
      const proofText = typeof body.proofText === 'string' ? body.proofText.trim() : '';
      const authorizedDomains = Array.isArray(body.authorizedDomains)
        ? body.authorizedDomains.filter((value): value is string => typeof value === 'string').map((value) => value.trim()).filter(Boolean)
        : [];
      const exclusions = Array.isArray(body.exclusions)
        ? body.exclusions.filter((value): value is string => typeof value === 'string').map((value) => value.trim()).filter(Boolean)
        : [];
      const authorizationRigor: AuthorizationRigor =
        body.authorizationRigor === 'signed_document' ||
        body.authorizationRigor === 'owner_email' ||
        body.authorizationRigor === 'honor_attestation'
          ? body.authorizationRigor
          : mission.authorizationRigor;
      const dateError = validateAuthorizationWindow(authorizationStartDate, authorizationEndDate);

      if (
        !targetUrl ||
        !authorizationRef ||
        !proofText ||
        authorizedDomains.length === 0 ||
        dateError ||
        body.confirmationText?.trim().toUpperCase() !== 'CONFIRMER' ||
        body.attestedCompliance !== true
      ) {
        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'MISSION_AUTHORIZATION_UPDATE_REJECTED',
          missionId: mission.id,
          target: targetUrl || mission.targetUrl,
          authorizationRef: authorizationRef || mission.authorizationRef,
          details: 'Correction refusée : informations obligatoires, attestation ou confirmation explicite manquante.',
        });
        res.status(400).json({
          error: dateError || 'Renseignez la cible, la portée, la période de validité, la preuve et la référence, cochez l’attestation et saisissez CONFIRMER.',
        });
        return;
      }

      let attachment: ReturnType<typeof parseOptionalPdfAttachment>;
      try {
        attachment = parseOptionalPdfAttachment(body.proofAttachment);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Pièce jointe PDF invalide.',
        });
        return;
      }

      const scopeValidation = await validateTargetScope(targetUrl, authorizedDomains, exclusions);
      const encrypted = encryptProof(proofText);
      const scopeChanged =
        targetUrl !== mission.targetUrl ||
        authorizationStartDate !== mission.authorizationStartDate ||
        authorizationEndDate !== mission.authorizationEndDate ||
        JSON.stringify(authorizedDomains) !== JSON.stringify(mission.authorizedDomains) ||
        JSON.stringify(exclusions) !== JSON.stringify(mission.exclusions);
      let targetHostname: string;
      try {
        targetHostname = new URL(targetUrl).hostname;
      } catch {
        targetHostname = targetUrl;
      }

      mission.targetUrl = targetUrl;
      mission.targetHostname = targetHostname;
      mission.authorizedDomains = authorizedDomains;
      mission.exclusions = exclusions;
      mission.authorizationRigor = authorizationRigor;
      mission.authorizationRef = authorizationRef;
      mission.authorizationStartDate = authorizationStartDate;
      mission.authorizationEndDate = authorizationEndDate;
      mission.proofSummary = encrypted.maskedPreview;
      mission.proofEncryptedFingerprint = encrypted.fingerprint;
      if (attachment) {
        mission.proofAttachmentName = attachment.fileName;
        mission.proofAttachmentMime = attachment.mimeType;
        mission.proofAttachmentFingerprint = attachment.fingerprint;
      } else {
        delete mission.proofAttachmentName;
        delete mission.proofAttachmentMime;
        delete mission.proofAttachmentFingerprint;
      }
      mission.scopeValidation = scopeValidation;
      mission.status = scopeValidation.valid ? 'en_attente_validation' : 'bloquee';
      mission.authorizationReview = { status: 'pending' };
      mission.updatedAt = new Date().toISOString();
      if (scopeChanged) {
        mission.passiveRecon = undefined;
        mission.rawImportedFindings = [];
        mission.aiInterpretation = undefined;
      }

      updateMissionAuthorization(mission, encrypted.encryptedBlob, attachment?.encryptedBlob ?? null);
      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: scopeValidation.valid
          ? 'MISSION_AUTHORIZATION_RESUBMITTED_FOR_REVIEW'
          : 'MISSION_SCOPE_BLOCKED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef,
        details: `Portée et période ${authorizationStartDate}–${authorizationEndDate} modifiées. ${scopeValidation.reason} · Preuve rechiffrée (${encrypted.fingerprint}).${scopeChanged ? ' Les résultats associés à l’ancienne portée ou période ont été retirés.' : ''}`,
      });

      res.json({
        mission,
        error: scopeValidation.valid ? undefined : scopeValidation.reason,
      });
    },
  );

  app.get(
    '/api/missions/:id/authorization-proof',
    requireAuth,
    requireRole(['admin']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (mission.scopeValidation.valid === false || mission.status === 'bloquee') {
        res.status(409).json({ error: 'Corrigez la portée avant de vérifier la preuve.' });
        return;
      }
      if (
        mission.authorizationReview?.status === 'approved' ||
        mission.authorizationReview?.status === 'rejected'
      ) {
        res.status(409).json({ error: 'Cette preuve a déjà été examinée. Pour la soumettre à nouveau, remplacez-la.' });
        return;
      }

      const encryptedProof = getEncryptedProofBlob(mission.id);
      if (!encryptedProof) {
        res.status(404).json({ error: 'Preuve chiffrée introuvable.' });
        return;
      }

      try {
        const proofText = decryptProof(encryptedProof);
        mission.authorizationReview = {
          ...(mission.authorizationReview ?? { status: 'pending' }),
          proofViewedBy: actor.id,
          proofViewedAt: new Date().toISOString(),
        };
        mission.status = 'en_attente_validation';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);
        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'MISSION_AUTHORIZATION_PROOF_VIEWED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Preuve déchiffrée pour examen manuel (${mission.proofEncryptedFingerprint}).`,
        });
        res.json({ mission, proofText });
      } catch (error) {
        res.status(500).json({
          error: error instanceof Error
            ? `Impossible de déchiffrer la preuve : ${error.message}`
            : 'Impossible de déchiffrer la preuve.',
        });
      }
    },
  );

  app.get(
    '/api/missions/:id/authorization-proof/attachment',
    requireAuth,
    requireRole(['admin']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission || !mission.proofAttachmentName) {
        res.status(404).json({ error: 'Aucune pièce jointe PDF chiffrée pour cette mission.' });
        return;
      }

      const encryptedAttachment = getEncryptedProofAttachmentBlob(mission.id);
      if (!encryptedAttachment) {
        res.status(404).json({ error: 'Pièce jointe introuvable dans le coffre.' });
        return;
      }

      try {
        const pdfBuffer = decryptBinaryProof(encryptedAttachment);
        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'MISSION_AUTHORIZATION_PDF_DOWNLOADED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Document PDF déchiffré pour revue (${mission.proofAttachmentName} · ${mission.proofAttachmentFingerprint}).`,
        });
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="${mission.proofAttachmentName}"`);
        res.send(pdfBuffer);
      } catch (error) {
        res.status(500).json({
          error: error instanceof Error ? error.message : 'Impossible de déchiffrer le PDF.',
        });
      }
    },
  );

  app.post(
    '/api/missions/:id/authorization-review',
    requireAuth,
    requireRole(['admin']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      const body = req.body as {
        decision?: unknown;
        reviewNote?: unknown;
        confirmationText?: unknown;
      };
      const decision = body.decision === 'approve' || body.decision === 'reject'
        ? body.decision
        : null;
      const reviewNote = typeof body.reviewNote === 'string' ? body.reviewNote.trim() : '';
      if (
        !decision ||
        !reviewNote ||
        reviewNote.length > 2000 ||
        body.confirmationText !== 'CONFIRMER' ||
        mission.authorizationReview?.proofViewedBy !== actor.id
      ) {
        res.status(400).json({
          error: 'Consultez la preuve, renseignez le motif et saisissez CONFIRMER avant de valider la décision.',
        });
        return;
      }
      if (mission.authorizationReview.status === 'approved' || mission.authorizationReview.status === 'rejected') {
        res.status(409).json({ error: 'Cette preuve a déjà fait l’objet d’une décision.' });
        return;
      }

      if (decision === 'approve') {
        const dateError = validateAuthorizationWindow(
          mission.authorizationStartDate ?? '',
          mission.authorizationEndDate ?? '',
        );
        if (dateError || isAuthorizationWindowExpired(mission.authorizationEndDate)) {
          const error = dateError || 'La période de validité est déjà expirée. Mettez à jour la preuve et les dates avant approbation.';
          appendAuditLog({
            actorName: actor.name,
            actorRole: actor.role,
            action: 'MISSION_AUTHORIZATION_APPROVAL_BLOCKED_BY_DATES',
            missionId: mission.id,
            target: mission.targetUrl,
            authorizationRef: mission.authorizationRef,
            details: error,
          });
          res.status(409).json({ mission, error });
          return;
        }

        const scopeValidation = await validateTargetScope(
          mission.targetUrl,
          mission.authorizedDomains,
          mission.exclusions,
        );
        mission.scopeValidation = scopeValidation;
        if (!scopeValidation.valid) {
          mission.status = 'bloquee';
          mission.authorizationReview = { status: 'pending' };
          mission.updatedAt = new Date().toISOString();
          updateMissionRecord(mission);
          appendAuditLog({
            actorName: actor.name,
            actorRole: actor.role,
            action: 'MISSION_AUTHORIZATION_APPROVAL_BLOCKED',
            missionId: mission.id,
            target: mission.targetUrl,
            authorizationRef: mission.authorizationRef,
            details: `Approbation refusée par le contrôle de portée : ${scopeValidation.reason}`,
          });
          res.status(409).json({ mission, error: scopeValidation.reason });
          return;
        }
      }

      const reviewedAt = new Date().toISOString();
      mission.authorizationReview = {
        status: decision === 'approve' ? 'approved' : 'rejected',
        proofViewedBy: actor.id,
        proofViewedAt: mission.authorizationReview.proofViewedAt,
        reviewerId: actor.id,
        reviewerName: actor.name,
        reviewedAt,
        reviewNote,
      };
      mission.status = decision === 'approve' ? 'planifiee' : 'autorisation_refusee';
      mission.updatedAt = reviewedAt;
      updateMissionRecord(mission);
      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: decision === 'approve'
          ? 'MISSION_AUTHORIZATION_APPROVED'
          : 'MISSION_AUTHORIZATION_REJECTED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Décision manuelle : ${decision === 'approve' ? 'preuve acceptée' : 'preuve refusée'}. Motif : ${reviewNote}`,
      });
      res.json({ mission });
    },
  );

  // 5. Passive Reconnaissance (Module 4.2)
  app.post(
    '/api/missions/:id/passive-recon',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'PASSIVE_RECON', res)) return;

      const scopeCheck = await validateTargetScope(
        mission.targetUrl,
        mission.authorizedDomains,
        mission.exclusions,
      );
      if (!scopeCheck.valid) {
        mission.scopeValidation = scopeCheck;
        mission.status = 'bloquee';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'OUT_OF_SCOPE_BLOCKED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: scopeCheck.reason,
        });

        res.status(403).json({ error: scopeCheck.reason, mission });
        return;
      }

      try {
        const { result, findings } = await runPassiveRecon(
          mission.targetUrl,
          mission.authorizedDomains,
          mission.exclusions,
        );
        mission.passiveRecon = result;
        mission.scopeValidation = scopeCheck;
        mission.status = 'en_cours';
        mission.updatedAt = new Date().toISOString();

        // Replace previous passive_recon findings if re-run
        const nonPassive = mission.rawImportedFindings.filter((f) => f.sourceTool !== 'passive_recon');
        mission.rawImportedFindings = [...findings, ...nonPassive];
        appendPostureSnapshot(mission);
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'PASSIVE_RECON_COMPLETED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Reconnaissance passive exécutée : ${findings.length} observation(s) relevée(s) (DNS, TLS, en-têtes HTTP).`,
        });

        res.json({ mission, passiveRecon: result, findings });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Échec de la reconnaissance passive.',
        });
      }
    },
  );

  // 6. Active scan execution (safe checks côté serveur uniquement)
  app.post(
    '/api/missions/:id/scans',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'ACTIVE_SCAN', res)) return;

      const scopeCheck = await validateTargetScope(
        mission.targetUrl,
        mission.authorizedDomains,
        mission.exclusions,
      );
      if (!scopeCheck.valid) {
        mission.scopeValidation = scopeCheck;
        mission.status = 'bloquee';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'OUT_OF_SCOPE_BLOCKED_SCAN',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: scopeCheck.reason,
        });

        res.status(403).json({ error: scopeCheck.reason, mission });
        return;
      }

      if (mission.scans.some((scan) => scan.status === 'running')) {
        res.status(409).json({ error: 'Un scan est déjà en cours sur cette mission.' });
        return;
      }

      const body = req.body as {
        profileId?: ScanProfileId;
        rateLimitRps?: number;
        confirmationText?: string;
        attestedCompliance?: boolean;
      };
      const profileId: ScanProfileId =
        body.profileId && Object.hasOwn(SAFE_CHECK_PROFILES, body.profileId)
          ? body.profileId
          : 'passive_deep';
      const rateLimitRps = typeof body.rateLimitRps === 'number' && body.rateLimitRps > 0
        ? Math.min(body.rateLimitRps, SAFE_CHECK_PROFILES[profileId].maxRateLimitRps)
        : SAFE_CHECK_PROFILES[profileId].rateLimitRps;

      if (
        body.confirmationText?.trim().toUpperCase() !== 'CONFIRMER' ||
        body.attestedCompliance !== true
      ) {
        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'ACTIVE_SCAN_REJECTED_CONFIRMATION',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: 'Confirmation explicite manquante (CONFIRMER + attestation).',
        });
        res.status(400).json({
          error: 'Cochez l’attestation et saisissez CONFIRMER pour lancer le scan.',
        });
        return;
      }

      const resolvedIp = scopeCheck.resolvedIps[0];
      if (!resolvedIp) {
        res.status(403).json({
          error: 'Aucune adresse IP publique épinglable n’a été résolue pour cette cible.',
        });
        return;
      }

      const scanId = `scan-${crypto.randomUUID().slice(0, 8)}`;
      const now = new Date().toISOString();

      const scanExecution: ScanExecution = {
        id: scanId,
        profileId,
        profileLabel: SAFE_CHECK_PROFILES[profileId].label,
        status: 'running',
        startedAt: now,
        confirmedBy: actor.id,
        confirmationTimestamp: now,
        rateLimitRps,
        progress: 5,
        currentStep: 'Initialisation du contrôle épinglé par IP',
        containerSandboxId: 'safe-checks-async-worker',
        toolAvailability: {
          nmap: false,
          owaspZap: false,
          nikto: false,
          testssl: false,
        },
        findings: [],
        rawOutputSummary: '',
      };

      mission.scans.push(scanExecution);
      mission.status = 'en_cours';
      mission.updatedAt = now;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'ACTIVE_SCAN_STARTED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Scan défensif asynchrone démarré : ${SAFE_CHECK_PROFILES[profileId].label} (${rateLimitRps} req/s max · IP ${resolvedIp}).`,
      });

      const controller = new AbortController();
      activeScanControllers.set(scanId, { controller, missionId: mission.id });

      // Respond immediately with 202 and execute controlled scan asynchronously
      res.status(202).json({ mission, scan: scanExecution });

      void (async () => {
        try {
          const { findings, executedChecks, skippedChecks } = await runSafeChecks(
            mission.targetUrl,
            {
              profileId,
              resolvedIp,
              rateLimitRps,
              signal: controller.signal,
              onProgress: (progress, step) => {
                const latest = getMissionById(mission.id);
                const targetScan = latest?.scans.find((s) => s.id === scanId);
                if (latest && targetScan && targetScan.status === 'running') {
                  targetScan.progress = progress;
                  targetScan.currentStep = step;
                  latest.updatedAt = new Date().toISOString();
                  updateMissionRecord(latest);
                }
              },
            },
          );

          const latest = getMissionById(mission.id);
          const targetScan = latest?.scans.find((s) => s.id === scanId);
          if (!latest || !targetScan || targetScan.status === 'aborted') return;

          targetScan.status = 'completed';
          targetScan.finishedAt = new Date().toISOString();
          targetScan.progress = 100;
          targetScan.currentStep = 'Vérifications terminées';
          targetScan.findings = findings;
          targetScan.rawOutputSummary = `Modules exécutés : ${executedChecks.join(', ')}${skippedChecks.length > 0 ? ` · Ignorés : ${skippedChecks.join(', ')}` : ''}. ${findings.length} constat(s) relevé(s) à ${rateLimitRps} req/s (IP épinglée ${resolvedIp}).`;

          const nonSafe = latest.rawImportedFindings.filter((f) => f.sourceTool !== 'safe_checks');
          latest.rawImportedFindings = [...findings, ...nonSafe];
          latest.status = 'en_cours';
          latest.updatedAt = new Date().toISOString();
          appendPostureSnapshot(latest);
          updateMissionRecord(latest);

          appendAuditLog({
            actorName: actor.name,
            actorRole: actor.role,
            action: 'ACTIVE_SCAN_COMPLETED',
            missionId: latest.id,
            target: latest.targetUrl,
            authorizationRef: latest.authorizationRef,
            details: `Scan défensif terminé : ${findings.length} constat(s) relevé(s) via ${executedChecks.length} module(s).`,
          });
        } catch (err) {
          const latest = getMissionById(mission.id);
          const targetScan = latest?.scans.find((s) => s.id === scanId);
          if (!latest || !targetScan) return;

          const isAborted = err instanceof Error && err.name === 'AbortError';
          if (targetScan.status !== 'aborted') {
            targetScan.status = 'aborted';
            targetScan.finishedAt = new Date().toISOString();
            targetScan.currentStep = isAborted
              ? 'Interrompu par arrêt d’urgence'
              : 'Échec du scan';
            latest.updatedAt = new Date().toISOString();
            updateMissionRecord(latest);
          }

          if (!isAborted) {
            appendAuditLog({
              actorName: actor.name,
              actorRole: actor.role,
              action: 'ACTIVE_SCAN_FAILED',
              missionId: latest.id,
              target: latest.targetUrl,
              authorizationRef: latest.authorizationRef,
              details: err instanceof Error ? err.message : 'Échec inconnu du scan défensif.',
            });
          }
        } finally {
          activeScanControllers.delete(scanId);
        }
      })();
    },
  );

  // 7. Kill Switch (Arrêt d'urgence réel)
  app.post(
    '/api/missions/:id/scans/:scanId/kill',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      const scanId = String(req.params.scanId);
      const scan = mission.scans.find((s) => s.id === scanId);
      if (!scan) {
        res.status(404).json({ error: 'Exécution de scan introuvable.' });
        return;
      }

      if (scan.status !== 'running') {
        res.status(409).json({
          error: 'Ce scan n’est plus actif et ne nécessite pas d’interruption.',
        });
        return;
      }

      const entry = activeScanControllers.get(scanId);
      if (entry) {
        entry.controller.abort();
        activeScanControllers.delete(scanId);
      }

      scan.status = 'aborted';
      scan.finishedAt = new Date().toISOString();
      scan.currentStep = `Interrompu par arrêt d’urgence (${actor.name})`;
      scan.rawOutputSummary = scan.rawOutputSummary || 'Scan interrompu manuellement avant achèvement.';
      mission.updatedAt = new Date().toISOString();
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'ACTIVE_SCAN_KILLED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Arrêt d’urgence déclenché sur l’exécution ${scanId}.`,
      });

      res.json({ mission, scan });
    },
  );

  // 8. Import Raw Scanner Output (SARIF, Nuclei, Burp XML, Nmap XML, OWASP ZAP JSON, Nikto JSON, testssl JSON)
  app.post(
    '/api/missions/:id/import-raw',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'RAW_RESULTS_IMPORT', res)) return;

      try {
        const { rawContent, sourceTool } = req.body as {
          rawContent?: string;
          sourceTool?: RawScanFinding['sourceTool'];
        };
        const contentToParse = rawContent ?? '';

        const parsedFindings = parseRawToolOutput(contentToParse, sourceTool);
        const scopeCheck = validateFindingsAgainstScope(
          parsedFindings,
          mission.authorizedDomains,
          mission.exclusions,
        );
        if (!scopeCheck.valid) {
          appendAuditLog({
            actorName: actor.name,
            actorRole: actor.role,
            action: 'OUT_OF_SCOPE_IMPORT_BLOCKED',
            missionId: mission.id,
            target: mission.targetUrl,
            authorizationRef: mission.authorizationRef,
            details: scopeCheck.reason || 'Import bloqué : cible hors périmètre.',
          });
          res.status(403).json({ error: scopeCheck.reason });
          return;
        }

        const mergeResult = mergeImportedFindings(mission.rawImportedFindings, parsedFindings);
        mission.rawImportedFindings = mergeResult.findings;
        mission.status = 'en_cours';
        mission.updatedAt = new Date().toISOString();
        appendPostureSnapshot(mission);
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'RAW_RESULTS_IMPORTED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `${mergeResult.addedCount} nouveau(x) constat(s), ${mergeResult.duplicateCount} doublon(s) consolidé(s) depuis un rapport importé.`,
        });

        res.json({
          mission,
          importedCount: parsedFindings.length,
          addedCount: mergeResult.addedCount,
          duplicateCount: mergeResult.duplicateCount,
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Erreur lors du traitement du fichier brut.',
        });
      }
    },
  );

  // 9. AI Interpretation Module (Batching, Delta Snapshot, Remediation Tracking & Contextual Chat)
  app.post(
    '/api/missions/:id/ai-interpret',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'AI_INTERPRETATION', res)) return;

      try {
        // Save previous interpretation snapshot before generating the new one
        if (mission.aiInterpretation) {
          const snapshot = buildInterpretationSnapshot(
            mission.aiInterpretation,
            mission.rawImportedFindings,
          );
          const history = mission.aiInterpretationHistory ?? [];
          if (!history.some((item) => item.generatedAt === snapshot.generatedAt)) {
            mission.aiInterpretationHistory = [...history.slice(-4), snapshot];
          }
        }

        const interpretation = await interpretAuditFindingsWithAi(
          mission,
          mission.rawImportedFindings,
        );
        mission.aiInterpretation = interpretation;
        mission.status = 'terminee';
        mission.updatedAt = new Date().toISOString();
        appendPostureSnapshot(mission);
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'AI_INTERPRETATION_GENERATED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Interprétation IA (${interpretation.modelUsed}) : criticité globale ${interpretation.overallRiskLevel}, ${interpretation.findings.length} constat(s) traité(s) en ${interpretation.batchCount ?? 1} lot(s).`,
        });

        res.json({ mission, aiInterpretation: interpretation });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Erreur du moteur d’interprétation IA.';
        res.status(500).json({ error: message });
      }
    },
  );

  app.patch(
    '/api/missions/:id/findings/:findingId/remediation',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'REMEDIATION_TRACKING', res)) return;

      const findingId = String(req.params.findingId).trim();
      const body = req.body as { status?: unknown; note?: unknown };
      const validStatuses: FindingRemediationStatus[] = ['open', 'in_progress', 'fixed', 'accepted_risk'];
      const status = validStatuses.find((s) => s === body.status);
      if (!status) {
        res.status(400).json({ error: 'Statut de remédiation invalide.' });
        return;
      }

      const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
      const nextRemediations = { ...(mission.remediations ?? {}) };
      nextRemediations[findingId] = {
        status,
        ...(note ? { note } : {}),
        updatedBy: actor.name,
        updatedAt: new Date().toISOString(),
      };
      mission.remediations = nextRemediations;
      mission.updatedAt = new Date().toISOString();
      appendPostureSnapshot(mission);
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'FINDING_REMEDIATION_UPDATED',
        missionId: mission.id,
        target: `${mission.targetUrl} (${findingId})`,
        authorizationRef: mission.authorizationRef,
        details: `Statut de remédiation ${findingId} -> ${status}${note ? ` : ${note}` : ''}`,
      });

      res.json({ mission });
    },
  );

  app.patch(
    '/api/missions/:id/readiness',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      const body = req.body as { key?: unknown; checked?: unknown; note?: unknown };
      const validKey = READINESS_ITEMS.find((item) => item.key === body.key)?.key as
        | ReadinessChecklistKey
        | undefined;
      if (!validKey || typeof body.checked !== 'boolean') {
        res.status(400).json({ error: 'Point de préparation ou état invalide.' });
        return;
      }

      const note = typeof body.note === 'string' ? body.note.trim().slice(0, 500) : '';
      const now = new Date().toISOString();
      mission.readinessChecklist = {
        ...(mission.readinessChecklist ?? {}),
        [validKey]: {
          checked: body.checked,
          ...(note ? { note } : {}),
          updatedBy: actor.name,
          updatedAt: now,
        },
      };
      mission.updatedAt = now;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'MISSION_READINESS_UPDATED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Prérequis client "${validKey}" -> ${body.checked ? 'validé' : 'non validé'}${note ? ` (${note})` : ''}.`,
      });

      res.json({ mission });
    },
  );

  app.patch(
    '/api/missions/:id/owasp-controls/:controlId',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      const controlId = String(req.params.controlId).trim().toUpperCase();
      const definition = OWASP_TOP10_CATALOG.find((item) => item.id === controlId);
      if (!definition) {
        res.status(404).json({ error: 'Contrôle OWASP introuvable.' });
        return;
      }

      const body = req.body as { status?: unknown; note?: unknown };
      const validStatuses: OwaspControlStatus[] = [
        'not_evaluated',
        'compliant',
        'partial',
        'non_compliant',
        'not_applicable',
      ];
      const status = validStatuses.find((candidate) => candidate === body.status);
      if (!status) {
        res.status(400).json({ error: 'Statut de contrôle OWASP invalide.' });
        return;
      }

      const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
      const now = new Date().toISOString();
      mission.owaspControls = {
        ...(mission.owaspControls ?? {}),
        [controlId]: {
          status,
          ...(note ? { note } : {}),
          updatedBy: actor.name,
          updatedAt: now,
        },
      };
      mission.updatedAt = now;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'OWASP_CONTROL_UPDATED',
        missionId: mission.id,
        target: `${mission.targetUrl} (${definition.code})`,
        authorizationRef: mission.authorizationRef,
        details: `Contrôle ${definition.code} (${definition.title}) -> ${status}${note ? ` : ${note}` : ''}`,
      });

      res.json({ mission });
    },
  );

  // Manual vulnerability documentation with CVSS v3.1 scoring
  app.post(
    '/api/missions/:id/findings',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'MANUAL_FINDING', res)) return;

      const body = req.body as {
        title?: unknown;
        category?: unknown;
        portOrPath?: unknown;
        evidence?: unknown;
        cveOrCwe?: unknown;
        owaspCategory?: unknown;
        remediationAdvice?: unknown;
        cvssVector?: unknown;
        rawSeverity?: unknown;
      };

      const title = typeof body.title === 'string' ? body.title.trim().slice(0, 180) : '';
      const category = typeof body.category === 'string' && body.category.trim()
        ? body.category.trim().slice(0, 80)
        : 'Vulnérabilité applicative';
      const portOrPath = typeof body.portOrPath === 'string' && body.portOrPath.trim()
        ? body.portOrPath.trim().slice(0, 240)
        : '/';
      const evidence = typeof body.evidence === 'string' ? body.evidence.trim().slice(0, 3000) : '';
      const cveOrCwe = typeof body.cveOrCwe === 'string' ? body.cveOrCwe.trim().slice(0, 60) : '';
      const owaspCategory = typeof body.owaspCategory === 'string'
        ? body.owaspCategory.trim().slice(0, 40)
        : '';
      const remediationAdvice = typeof body.remediationAdvice === 'string'
        ? body.remediationAdvice.trim().slice(0, 2000)
        : '';
      const cvssVectorInput = typeof body.cvssVector === 'string' ? body.cvssVector.trim() : '';

      if (title.length < 3 || evidence.length < 5) {
        res.status(400).json({
          error: 'Le titre (min. 3 car.) et la constatation technique (min. 5 car.) sont obligatoires.',
        });
        return;
      }

      let cvssScore: number | undefined;
      let cvssVector: string | undefined;
      let rawSeverity: AuditFindingSeverity = 'Moyen';

      if (cvssVectorInput) {
        const parsedMetrics = parseCvssV31Vector(cvssVectorInput);
        if (!parsedMetrics) {
          res.status(400).json({ error: 'Vecteur CVSS v3.1 invalide.' });
          return;
        }
        const result = computeCvssV31(parsedMetrics);
        cvssScore = result.score;
        cvssVector = result.vector;
        rawSeverity = result.severity;
      } else {
        const validSeverities: AuditFindingSeverity[] = [
          'Critique',
          'Élevé',
          'Moyen',
          'Faible',
          'Informatif',
        ];
        if (typeof body.rawSeverity === 'string') {
          const matched = validSeverities.find((s) => s === body.rawSeverity);
          if (matched) rawSeverity = matched;
        }
      }

      const newFinding: RawScanFinding = {
        id: `MAN-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
        sourceTool: 'manual',
        title,
        category,
        rawSeverity,
        portOrPath,
        evidence,
        ...(cveOrCwe ? { cveOrCwe } : {}),
        ...(owaspCategory ? { owaspCategory } : {}),
        ...(remediationAdvice ? { remediationAdvice } : {}),
        ...(cvssScore !== undefined ? { cvssScore } : {}),
        ...(cvssVector ? { cvssVector } : {}),
        createdBy: actor.name,
        createdAt: new Date().toISOString(),
      };

      const scopeCheck = validateFindingsAgainstScope(
        [newFinding],
        mission.authorizedDomains,
        mission.exclusions,
      );
      if (!scopeCheck.valid) {
        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'OUT_OF_SCOPE_MANUAL_FINDING_BLOCKED',
          missionId: mission.id,
          target: portOrPath,
          authorizationRef: mission.authorizationRef,
          details: scopeCheck.reason || 'Constat manuel refusé : cible hors périmètre.',
        });
        res.status(403).json({ error: scopeCheck.reason });
        return;
      }

      mission.rawImportedFindings = [newFinding, ...mission.rawImportedFindings];
      if (mission.status === 'planifiee') {
        mission.status = 'en_cours';
      }
      mission.updatedAt = new Date().toISOString();
      appendPostureSnapshot(mission);
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'MANUAL_FINDING_ADDED',
        missionId: mission.id,
        target: `${mission.targetUrl} (${portOrPath})`,
        authorizationRef: mission.authorizationRef,
        details: `Constat manuel ${newFinding.id} (${rawSeverity}${cvssScore !== undefined ? ` · CVSS ${cvssScore.toFixed(1)}` : ''}) : ${title}`,
      });

      res.status(201).json({ mission, finding: newFinding });
    },
  );

  app.delete(
    '/api/missions/:id/findings/:findingId',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'MANUAL_FINDING_DELETE', res)) return;

      const findingId = String(req.params.findingId).trim();
      const target = mission.rawImportedFindings.find((f) => f.id === findingId);
      if (!target) {
        res.status(404).json({ error: 'Constat introuvable.' });
        return;
      }
      if (target.sourceTool !== 'manual') {
        res.status(400).json({ error: 'Seuls les constats saisis manuellement peuvent être supprimés.' });
        return;
      }

      mission.rawImportedFindings = mission.rawImportedFindings.filter((f) => f.id !== findingId);
      if (mission.remediations?.[findingId]) {
        const nextRem = { ...mission.remediations };
        delete nextRem[findingId];
        mission.remediations = nextRem;
      }
      if (mission.findingComments?.[findingId]) {
        const nextComments = { ...mission.findingComments };
        delete nextComments[findingId];
        mission.findingComments = nextComments;
      }
      mission.updatedAt = new Date().toISOString();
      appendPostureSnapshot(mission);
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'MANUAL_FINDING_DELETED',
        missionId: mission.id,
        target: `${mission.targetUrl} (${findingId})`,
        authorizationRef: mission.authorizationRef,
        details: `Constat manuel ${findingId} supprimé : ${target.title}`,
      });

      res.json({ mission });
    },
  );

  // Collaborative finding comments
  app.post(
    '/api/missions/:id/findings/:findingId/comments',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      const findingId = String(req.params.findingId).trim();
      const existsInRaw = mission.rawImportedFindings.some((f) => f.id === findingId);
      const existsInAi = (mission.aiInterpretation?.findings ?? []).some(
        (f) => f.findingId === findingId,
      );
      if (!existsInRaw && !existsInAi) {
        res.status(404).json({ error: 'Constat associé introuvable.' });
        return;
      }

      const body = req.body as { content?: unknown };
      const content = typeof body.content === 'string' ? body.content.trim() : '';
      if (content.length < 2 || content.length > 1000) {
        res.status(400).json({ error: 'Le commentaire doit contenir entre 2 et 1 000 caractères.' });
        return;
      }

      const comment: FindingComment = {
        id: `cmt-${crypto.randomUUID().slice(0, 8)}`,
        findingId,
        authorId: actor.id,
        authorName: actor.name,
        authorRole: actor.role,
        content,
        createdAt: new Date().toISOString(),
      };

      const existingComments = mission.findingComments?.[findingId] ?? [];
      mission.findingComments = {
        ...(mission.findingComments ?? {}),
        [findingId]: [...existingComments.slice(-49), comment],
      };
      mission.updatedAt = comment.createdAt;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'FINDING_COMMENT_ADDED',
        missionId: mission.id,
        target: `${mission.targetUrl} (${findingId})`,
        authorizationRef: mission.authorizationRef,
        details: `Note collaborative ajoutée sur ${findingId}.`,
      });

      res.status(201).json({ mission, comment });
    },
  );

  // OWASP WSTG v4.2 methodology worksheet
  app.patch(
    '/api/missions/:id/wstg/:itemId',
    requireAuth,
    requireRole(['admin', 'consultant']),
    (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }

      const itemId = String(req.params.itemId).trim().toUpperCase();
      const definition = WSTG_AUDIT_ITEMS.find((item) => item.id === itemId);
      if (!definition) {
        res.status(404).json({ error: 'Point de contrôle WSTG introuvable.' });
        return;
      }

      const body = req.body as { status?: unknown; note?: unknown };
      const validStatuses: WstgTestStatus[] = [
        'not_tested',
        'passed',
        'issue_found',
        'not_applicable',
      ];
      const status = validStatuses.find((candidate) => candidate === body.status);
      if (!status) {
        res.status(400).json({ error: 'Statut WSTG invalide.' });
        return;
      }

      const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
      const now = new Date().toISOString();
      mission.wstgChecklist = {
        ...(mission.wstgChecklist ?? {}),
        [itemId]: {
          status,
          ...(note ? { note } : {}),
          updatedBy: actor.name,
          updatedAt: now,
        },
      };
      mission.updatedAt = now;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'WSTG_CHECKPOINT_UPDATED',
        missionId: mission.id,
        target: `${mission.targetUrl} (${definition.code})`,
        authorizationRef: mission.authorizationRef,
        details: `Feuille WSTG ${definition.code} (${definition.title}) -> ${status}${note ? ` : ${note}` : ''}`,
      });

      res.json({ mission });
    },
  );

  app.post(
    '/api/missions/:id/ai-chat',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!requireApprovedAuthorization(mission, actor, 'AI_CHAT', res)) return;

      const body = req.body as { question?: unknown };
      const question = typeof body.question === 'string' ? body.question.trim() : '';
      if (question.length < 3 || question.length > 1500) {
        res.status(400).json({ error: 'Votre question doit contenir entre 3 et 1 500 caractères.' });
        return;
      }

      try {
        const { answer, modelUsed } = await askMissionDefensiveAssistant(mission, question);
        const now = new Date().toISOString();
        const userMessage: AiChatMessage = {
          id: `msg-${crypto.randomUUID().slice(0, 8)}`,
          role: 'user',
          authorName: actor.name,
          content: question,
          createdAt: now,
        };
        const assistantMessage: AiChatMessage = {
          id: `msg-${crypto.randomUUID().slice(0, 8)}`,
          role: 'assistant',
          content: answer,
          createdAt: new Date().toISOString(),
        };

        mission.aiChatHistory = [...(mission.aiChatHistory ?? []).slice(-28), userMessage, assistantMessage];
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'AI_DEFENSIVE_CHAT_QUERY',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Question défensive posée à l’assistant (${modelUsed}).`,
        });

        res.json({ mission, answer, modelUsed });
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Erreur lors de la réponse de l’assistant défensif.',
        });
      }
    },
  );

  // 9b. Autonomous audit agent (plan + execute non-intrusive, propose active steps for approval)
  app.post(
    '/api/missions/:id/agent-run',
    requireAuth,
    requireRole(['admin', 'consultant']),
    async (req: AuthenticatedRequest, res) => {
      const actor = req.user!;
      const mission = getMissionById(String(req.params.id));
      if (!mission) {
        res.status(404).json({ error: 'Mission introuvable.' });
        return;
      }
      if (!mission.scopeValidation.valid || mission.status === 'bloquee') {
        res.status(403).json({ error: 'Corrigez la portée de la mission avant de lancer l’agent.' });
        return;
      }

      const body = req.body as { objective?: unknown };
      const objective = typeof body.objective === 'string' ? body.objective.trim().slice(0, 500) : '';

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'AGENT_RUN_STARTED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: objective
          ? `Agent d’audit lancé. Objectif additionnel : ${objective}`
          : 'Agent d’audit lancé pour orchestrer la mission.',
      });

      try {
        const run = await runAuditAgent({
          mission,
          actor,
          objective,
          persist: (updated) => {
            updated.updatedAt = new Date().toISOString();
            updateMissionRecord(updated);
          },
          log: (action, details) => {
            appendAuditLog({
              actorName: actor.name,
              actorRole: actor.role,
              action,
              missionId: mission.id,
              target: mission.targetUrl,
              authorizationRef: mission.authorizationRef,
              details,
            });
          },
        });

        mission.agentRuns = [...(mission.agentRuns ?? []).slice(-19), run];
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'AGENT_RUN_COMPLETED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Agent terminé (statut ${run.status}, ${run.steps.length} étape(s), modèle ${run.modelUsed}).`,
        });

        res.json({ mission, run });
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Erreur lors de l’exécution de l’agent d’audit.',
        });
      }
    },
  );

  // 10. Audit Log Export & Integrity Verification
  app.get('/api/audit-logs', requireAuth, requireRole(['admin']), (_req, res) => {
    res.json({
      logs: getAuditLogs(),
      verification: verifyLedgerIntegrity(),
    });
  });

  app.post('/api/missions/:id/report-exported', requireAuth, (req: AuthenticatedRequest, res) => {
    const actor = req.user!;
    const mission = getMissionById(String(req.params.id));
    if (!mission) {
      res.status(404).json({ error: 'Mission introuvable.' });
      return;
    }
    if (!requireApprovedAuthorization(mission, actor, 'REPORT_EXPORT', res)) return;
    const { format } = req.body as { format?: string };
    appendAuditLog({
      actorName: actor.name,
      actorRole: actor.role,
      action: 'REPORT_EXPORTED',
      missionId: mission.id,
      target: mission.targetUrl,
      authorizationRef: mission.authorizationRef,
      details: `Export du rapport d’audit au format ${String(format || 'PDF').toUpperCase()}.`,
    });
    res.json({ ok: true });
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'Point de terminaison API introuvable.' });
  });

  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const frontDistDir = path.resolve(currentDir, '../front/dist');
  if (fs.existsSync(frontDistDir)) {
    app.use(express.static(frontDistDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(frontDistDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT || process.env.API_PORT) || 3000;
  const host = process.env.API_HOST || '0.0.0.0';
  app.listen(port, host, () => {
    console.log(`VigieAudit API running on http://${host}:${port}`);
  });
}

startServer();
