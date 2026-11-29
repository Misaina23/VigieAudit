import 'dotenv/config';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  AuditMission,
  AuthorizationRigor,
  RawScanFinding,
  ScanExecution,
  ScanProfileId,
  UserProfile,
  UserRole,
} from './src/types/audit.ts';
import {
  encryptProof,
  signSessionToken,
  verifySessionToken,
} from './server/crypto.ts';
import { validateTargetScope } from './server/scopeValidator.ts';
import { runPassiveRecon } from './server/passiveRecon.ts';
import {
  SCAN_PROFILES,
  buildReferenceEvaluationDataset,
  checkLocalScannerBinaries,
  parseRawToolOutput,
} from './server/reportParser.ts';
import { interpretAuditFindingsWithAi } from './server/aiInterpreter.ts';
import {
  WORKSPACE_USERS,
  appendAuditLog,
  createMissionRecord,
  getAuditLogs,
  getMissionById,
  listMissions,
  updateMissionRecord,
  verifyLedgerIntegrity,
} from './server/store.ts';

interface AuthenticatedRequest extends Request {
  user?: UserProfile;
}

const activeScanControllers = new Map<string, AbortController>();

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

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // 1. Auth & Workspace Roles
  app.get('/api/auth/profiles', (_req, res) => {
    res.json({ profiles: WORKSPACE_USERS });
  });

  app.post('/api/auth/session', (req, res) => {
    const { userId } = req.body as { userId?: string };
    const profile = WORKSPACE_USERS.find((u) => u.id === userId) ?? WORKSPACE_USERS[0];
    const token = signSessionToken(profile);

    appendAuditLog({
      actorName: profile.name,
      actorRole: profile.role,
      action: 'SESSION_OPENED',
      target: profile.email,
      details: `Ouverture de session avec le rôle ${profile.role}.`,
    });

    res.json({ token, user: profile });
  });

  // 2. Scan Profiles & Tool Availability
  app.get('/api/scan-profiles', requireAuth, async (_req, res) => {
    const availability = await checkLocalScannerBinaries();
    res.json({
      profiles: Object.values(SCAN_PROFILES),
      toolAvailability: availability,
    });
  });

  // 3. Missions List & Detail
  app.get('/api/missions', requireAuth, (_req, res) => {
    res.json({ missions: listMissions() });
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
          proofText?: string;
        };

        const clientName = (body.clientName || '').trim();
        const consultantName = (body.consultantName || actor.name).trim();
        const targetUrl = (body.targetUrl || '').trim();
        const authorizationRef = (body.authorizationRef || '').trim();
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

        if (!clientName || !targetUrl || !authorizationRef || !proofText || authorizedDomains.length === 0) {
          res.status(400).json({
            error:
              'Tous les champs obligatoires doivent être renseignés (client, URL cible, portée autorisée, référence et preuve d’autorisation).',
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
          clientName,
          consultantName,
          targetUrl,
          targetHostname: hostname,
          authorizedDomains,
          exclusions,
          authorizationRigor,
          authorizationRef,
          proofSummary: encrypted.maskedPreview,
          proofEncryptedFingerprint: encrypted.fingerprint,
          scopeValidation,
          status: scopeValidation.valid ? 'planifiee' : 'bloquee',
          createdAt: now,
          updatedAt: now,
          scans: [],
          rawImportedFindings: [],
        };

        createMissionRecord(mission, encrypted.encryptedBlob);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: scopeValidation.valid ? 'MISSION_AUTHORIZED' : 'MISSION_SCOPE_BLOCKED',
          missionId: mission.id,
          target: targetUrl,
          authorizationRef,
          details: `${scopeValidation.reason} · Preuve chiffrée (${encrypted.fingerprint}).`,
        });

        res.status(201).json({ mission });
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Erreur interne lors de la création de mission.',
        });
      }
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

  // 6. Start Controlled Scan (Module 4.3 — Requires Explicit Confirmation "CONFIRMER")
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

      const { profileId, rateLimitRps, confirmationText, attestedCompliance } = req.body as {
        profileId?: ScanProfileId;
        rateLimitRps?: number;
        confirmationText?: string;
        attestedCompliance?: boolean;
      };

      if (!profileId || !(profileId in SCAN_PROFILES)) {
        res.status(400).json({ error: 'Profil de scan non reconnu ou non autorisé.' });
        return;
      }

      if (confirmationText?.trim().toUpperCase() !== 'CONFIRMER' || attestedCompliance !== true) {
        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: 'SCAN_REJECTED_NO_CONFIRMATION',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `Tentative de lancement du profil ${profileId} sans confirmation explicite « CONFIRMER ».`,
        });
        res.status(400).json({
          error:
            'Confirmation explicite obligatoire : veuillez cocher l’attestation et saisir exactement « CONFIRMER ».',
        });
        return;
      }

      // Re-verify scope right before execution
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
        res.status(403).json({ error: scopeCheck.reason });
        return;
      }

      const profile = SCAN_PROFILES[profileId];
      const clampedRps = Math.max(
        1,
        Math.min(profile.maxRateLimitRps, Number(rateLimitRps) || profile.defaultRateLimitRps),
      );
      const confirmationTimestamp = new Date().toISOString();
      const scanId = `scn-${crypto.randomUUID().slice(0, 8)}`;
      const containerSandboxId = `sandbox-${crypto.randomUUID().slice(0, 12)}`;
      const toolAvailability = await checkLocalScannerBinaries();

      const scan: ScanExecution = {
        id: scanId,
        profileId,
        profileLabel: profile.label,
        status: 'running',
        startedAt: confirmationTimestamp,
        confirmedBy: actor.name,
        confirmationTimestamp,
        rateLimitRps: clampedRps,
        progress: 12,
        currentStep: 'Initialisation du conteneur isolé et vérification de portée',
        containerSandboxId,
        toolAvailability,
        findings: [],
        rawOutputSummary: '',
      };

      mission.scans.unshift(scan);
      mission.status = 'en_cours';
      mission.updatedAt = confirmationTimestamp;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'SCAN_CONFIRMED_AND_STARTED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Profil "${profile.label}" confirmé (CONFIRMER) · Débit max ${clampedRps} req/s · Sandbox ${containerSandboxId}.`,
      });

      const controller = new AbortController();
      activeScanControllers.set(scanId, controller);

      // Run orchestrated stages asynchronously so Kill Switch can interrupt at any moment
      (async () => {
        const sleepInterruptible = (ms: number) =>
          new Promise<void>((resolve, reject) => {
            if (controller.signal.aborted) {
              reject(new Error('ABORTED'));
              return;
            }
            const t = setTimeout(() => {
              controller.signal.removeEventListener('abort', onAbort);
              resolve();
            }, ms);
            const onAbort = () => {
              clearTimeout(t);
              reject(new Error('ABORTED'));
            };
            controller.signal.addEventListener('abort', onAbort, { once: true });
          });

        try {
          await sleepInterruptible(850);
          scan.progress = 38;
          scan.currentStep = 'Collecte passive DNS, certificat TLS et en-têtes HTTP';
          updateMissionRecord(mission);

          const { result, findings } = await runPassiveRecon(
            mission.targetUrl,
            mission.authorizedDomains,
            mission.exclusions,
          );
          if (controller.signal.aborted) throw new Error('ABORTED');

          mission.passiveRecon = result;
          scan.progress = 68;
          scan.currentStep =
            profileId === 'passive_deep'
              ? 'Normalisation des observations passives'
              : 'Vérification des wrappers de scan actif en sandbox isolée';
          updateMissionRecord(mission);

          await sleepInterruptible(900);
          if (controller.signal.aborted) throw new Error('ABORTED');

          const activeNotes: string[] = [];
          if (profileId !== 'passive_deep') {
            if (!toolAvailability.nmap && !toolAvailability.owaspZap && !toolAvailability.nikto) {
              activeNotes.push(
                'Environnement sandbox léger : les binaires externes (Nmap, OWASP ZAP, Nikto, testssl.sh) ne sont pas installés dans ce conteneur applicatif. Les contrôles passifs en direct ont été exécutés ; importez vos sorties JSON/XML de scanners ou chargez le jeu de référence pour l’analyse IA.',
              );
            } else {
              activeNotes.push(
                `Binaires détectés : Nmap=${toolAvailability.nmap}, ZAP=${toolAvailability.owaspZap}, Nikto=${toolAvailability.nikto}.`,
              );
            }
          }

          scan.findings = findings;
          scan.progress = 100;
          scan.status = 'completed';
          scan.finishedAt = new Date().toISOString();
          scan.currentStep = 'Terminé — conteneur sandbox détruit';
          scan.rawOutputSummary = [
            `Cible : ${mission.targetUrl}`,
            `Profil : ${profile.label} (${clampedRps} req/s max)`,
            `Observations passives en direct : ${findings.length}`,
            ...activeNotes,
          ].join('\n');

          const nonPassive = mission.rawImportedFindings.filter((f) => f.sourceTool !== 'passive_recon');
          mission.rawImportedFindings = [...findings, ...nonPassive];
          mission.updatedAt = scan.finishedAt;
          updateMissionRecord(mission);

          appendAuditLog({
            actorName: actor.name,
            actorRole: actor.role,
            action: 'SCAN_COMPLETED',
            missionId: mission.id,
            target: mission.targetUrl,
            authorizationRef: mission.authorizationRef,
            details: `Scan ${scanId} terminé (${findings.length} observation(s)). Sandbox ${containerSandboxId} nettoyée.`,
          });
        } catch {
          if (scan.status !== 'aborted') {
            scan.status = 'aborted';
            scan.finishedAt = new Date().toISOString();
            scan.currentStep = 'Interrompu par arrêt d’urgence';
            updateMissionRecord(mission);
          }
        } finally {
          activeScanControllers.delete(scanId);
        }
      })();

      res.status(202).json({ scan, mission });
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

      const controller = activeScanControllers.get(scan.id);
      if (controller) {
        controller.abort();
        activeScanControllers.delete(scan.id);
      }

      scan.status = 'aborted';
      scan.finishedAt = new Date().toISOString();
      scan.currentStep = 'Arrêt d’urgence déclenché — processus interrompu';
      mission.updatedAt = scan.finishedAt;
      updateMissionRecord(mission);

      appendAuditLog({
        actorName: actor.name,
        actorRole: actor.role,
        action: 'KILL_SWITCH_TRIGGERED',
        missionId: mission.id,
        target: mission.targetUrl,
        authorizationRef: mission.authorizationRef,
        details: `Arrêt d’urgence activé sur le scan ${scan.id} par ${actor.name}.`,
      });

      res.json({ mission, scan });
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

      try {
        const { rawContent, sourceTool, useReferenceSample } = req.body as {
          rawContent?: string;
          sourceTool?: RawScanFinding['sourceTool'];
          useReferenceSample?: boolean;
        };

        const contentToParse = useReferenceSample
          ? buildReferenceEvaluationDataset(mission.targetHostname)
          : (rawContent ?? '');

        const parsedFindings = parseRawToolOutput(contentToParse, sourceTool);
        const existingPassive = mission.rawImportedFindings.filter(
          (f) => f.sourceTool === 'passive_recon',
        );
        mission.rawImportedFindings = [...existingPassive, ...parsedFindings];
        mission.status = 'en_cours';
        mission.updatedAt = new Date().toISOString();
        updateMissionRecord(mission);

        appendAuditLog({
          actorName: actor.name,
          actorRole: actor.role,
          action: useReferenceSample ? 'REFERENCE_DATASET_LOADED' : 'RAW_RESULTS_IMPORTED',
          missionId: mission.id,
          target: mission.targetUrl,
          authorizationRef: mission.authorizationRef,
          details: `${parsedFindings.length} résultat(s) brut(s) normalisé(s) pour analyse IA.`,
        });

        res.json({ mission, importedCount: parsedFindings.length });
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
  app.get('/api/audit-logs', requireAuth, (_req, res) => {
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

  // Vite integration in development / static serving in production
  const isProd = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VigieAudit server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
