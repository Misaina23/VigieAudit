import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type {
  AuditMission,
  AuthorizationRigor,
  RawScanFinding,
  ScanExecution,
  ScanProfileId,
  UserProfile,
  UserRole,
} from '@shared/types/audit';
import {
  isAuthorizationWindowActive,
  isAuthorizationWindowExpired,
  isAuthorizationWindowUpcoming,
  validateAuthorizationWindow,
} from '@shared/authorizationWindow';
import {
  assertSecuritySecretsConfigured,
  decryptProof,
  encryptProof,
  verifySessionToken,
} from './crypto.ts';
import { validateTargetScope } from './scopeValidator.ts';
import { getAuthProfiles, createAuthSession } from './auth.ts';
import { runSafeChecks, SAFE_CHECK_PROFILES } from './safeChecks/index.ts';
import { runPassiveRecon } from './passiveRecon.ts';
import { mergeImportedFindings, parseRawToolOutput } from './reportParser.ts';
import { interpretAuditFindingsWithAi } from './aiInterpreter.ts';
import {
  appendAuditLog,
  createMissionRecord,
  getAuditLogs,
  getEncryptedProofBlob,
  getMissionById,
  getMissionByIdForUser,
  listMissions,
  listMissionsForUser,
  updateMissionAuthorization,
  updateMissionRecord,
  verifyLedgerIntegrity,
} from './store.ts';

interface AuthenticatedRequest extends Request {
  user?: UserProfile;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentification requise (jeton Bearer manquant).' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const user = verifySessionToken(token);
  if (!user) {
    res.status(401).json({ error: 'Session expirée ou jeton invalide.' });
    return;
  }
  req.user = user;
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

async function startServer() {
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
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
      res.setHeader('Vary', 'Origin');
    }

    if (req.method === 'OPTIONS') {
      res.sendStatus(!origin || allowedOrigins.has(origin) ? 204 : 403);
      return;
    }
    next();
  });

  app.use(express.json({ limit: '2mb' }));

  // 1. Auth & Workspace Roles
  app.get('/api/auth/profiles', (_req, res) => {
    res.json({ profiles: getAuthProfiles() });
  });

  app.post('/api/auth/session', (req, res) => {
    try {
      const body = req.body as { userId?: string };
      if (!body.userId) {
        res.status(400).json({ error: 'Identifiant utilisateur requis.' });
        return;
      }
      const session = createAuthSession(body.userId);
      res.json(session);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Impossible d’ouvrir une session.',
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
        riskLevel: 'Faible' as const,
        estimatedDuration: 'Environ 1 minute',
        requiresConfirmation: true,
        defaultRateLimitRps: profile.rateLimitRps,
        maxRateLimitRps: profile.rateLimitRps,
        description: 'Vérifications défensives côté serveur uniquement (DNS, TLS, en-têtes HTTP). Aucun code d’exploitation ni payload.',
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

        const dateError = validateAuthorizationWindow(authorizationStartDate, authorizationEndDate);
        if (!clientName || !targetUrl || !authorizationRef || !proofText || authorizedDomains.length === 0 || dateError) {
          res.status(400).json({
            error: dateError ||
              'Tous les champs obligatoires doivent être renseignés (client, URL cible, portée autorisée, référence, période de validité et preuve d’autorisation).',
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
          scopeValidation,
          status: scopeValidation.valid ? 'en_attente_validation' : 'bloquee',
          authorizationReview: { status: 'pending' },
          createdAt: now,
          updatedAt: now,
          scans: [],
          rawImportedFindings: [],
        };

        createMissionRecord(mission, encrypted.encryptedBlob);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: scopeValidation.valid
            ? 'MISSION_AUTHORIZATION_PENDING_REVIEW'
            : 'MISSION_SCOPE_BLOCKED',
          missionId: mission.id,
          target: targetUrl,
          authorizationRef,
          details: `${scopeValidation.reason} · Validité UTC ${authorizationStartDate} à ${authorizationEndDate} · Preuve chiffrée (${encrypted.fingerprint}).`,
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
        isAuthorizationWindowActive(mission.authorizationStartDate, mission.authorizationEndDate) &&
        mission.scopeValidation.valid
      ) {
        res.status(409).json({ error: 'Cette action est réservée aux missions bloquées, refusées ou dont la période autorisée est inactive.' });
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
      mission.scopeValidation = scopeValidation;
      mission.status = scopeValidation.valid ? 'en_attente_validation' : 'bloquee';
      mission.authorizationReview = { status: 'pending' };
      mission.updatedAt = new Date().toISOString();
      if (scopeChanged) {
        mission.passiveRecon = undefined;
        mission.rawImportedFindings = [];
        mission.aiInterpretation = undefined;
      }

      updateMissionAuthorization(mission, encrypted.encryptedBlob);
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
      const profileId = body.profileId || 'passive_deep';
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
        progress: 0,
        currentStep: 'Initialisation des vérifications défensives',
        containerSandboxId: 'safe-checks-backend',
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
        details: `Scan défensif démarré : ${SAFE_CHECK_PROFILES[profileId].label} (${rateLimitRps} req/s max).`,
      });

      try {
        const { findings, executedChecks, skippedChecks, modules } = await runSafeChecks(
          mission.targetUrl,
        );

        scanExecution.status = 'completed';
        scanExecution.finishedAt = new Date().toISOString();
        scanExecution.progress = 100;
        scanExecution.currentStep = 'Vérifications terminées';
        scanExecution.findings = findings;
        scanExecution.rawOutputSummary = `Modules exécutés : ${executedChecks.join(', ')}${skippedChecks.length > 0 ? ` · Ignorés : ${skippedChecks.join(', ')}` : ''}. ${findings.length} constat(s) relevé(s).`;

        const nonSafe = mission.rawImportedFindings.filter((f) => f.sourceTool !== 'safe_checks');
        mission.rawImportedFindings = [...findings, ...nonSafe];
        mission.status = 'en_cours';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'ACTIVE_SCAN_COMPLETED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Scan défensif terminé : ${findings.length} constat(s) relevé(s) via ${executedChecks.length} module(s).`,
        });

        res.json({ mission, scan: scanExecution, modules });
      } catch (err) {
        scanExecution.status = 'aborted';
        scanExecution.finishedAt = new Date().toISOString();
        scanExecution.currentStep = 'Échec du scan';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'ACTIVE_SCAN_FAILED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: err instanceof Error ? err.message : 'Échec inconnu du scan défensif.',
        });

        res.status(500).json({
          error: err instanceof Error ? err.message : 'Échec du scan défensif.',
        });
      }
    },
  );

  // 7. Kill Switch (Arrêt d'urgence)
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

      const scan = mission.scans.find((s) => s.id === String(req.params.scanId));
      if (!scan) {
        res.status(404).json({ error: 'Exécution de scan introuvable.' });
        return;
      }

      res.status(503).json({
        error: 'Aucun processus de scan contrôlé n’est actuellement actif ; l’historique n’a pas été modifié.',
      });
    },
  );

  // 8. Import Raw Scanner Output (Nmap XML, OWASP ZAP JSON, Nikto JSON, testssl JSON)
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
        const mergeResult = mergeImportedFindings(mission.rawImportedFindings, parsedFindings);
        mission.rawImportedFindings = mergeResult.findings;
        mission.status = 'en_cours';
        mission.updatedAt = new Date().toISOString();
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

  // 9. AI Interpretation Module (Module 4.4)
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
        const interpretation = await interpretAuditFindingsWithAi(
          mission,
          mission.rawImportedFindings,
        );
        mission.aiInterpretation = interpretation;
        mission.status = 'terminee';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'AI_INTERPRETATION_GENERATED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Interprétation IA (${interpretation.modelUsed}) : criticité globale ${interpretation.overallRiskLevel}, ${interpretation.findings.length} constat(s) priorisé(s).`,
        });

        res.json({ mission, aiInterpretation: interpretation });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Erreur du moteur d’interprétation IA.';
        res.status(500).json({ error: message });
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

  const port = Number(process.env.API_PORT) || 3000;
  const host = process.env.API_HOST || '127.0.0.1';
  app.listen(port, host, () => {
    console.log(`VigieAudit API running on http://${host}:${port}`);
  });
}

startServer();
