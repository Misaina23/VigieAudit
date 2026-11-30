import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  ArrowLeft,
  CheckCircle2,
  Download,
  FileCode2,
  FileText,
  Globe,
  Lock,
  Play,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import type {
  AuditMission,
  RawScanFinding,
  ScanProfileDefinition,
  ScanProfileId,
  UserRole,
} from '../../shared/types/audit';
import { includeSafetyBoundaries } from '../../shared/safetyPolicy';
import { isAuthorizationWindowActive } from '../../shared/authorizationWindow';
import {
  exportMissionJsonArchive,
  exportMissionPdf,
  exportMissionWordDoc,
} from '../utils/reportGenerator';
import { apiFetch } from '../lib/api';
import { MissionStatusText, SeverityText } from './StatusIndicator';
import { Pagination } from './Pagination';

interface MissionWorkspaceProps {
  mission: AuditMission;
  token: string;
  userRole: UserRole;
  onBack: () => void;
  onMissionUpdated: (mission: AuditMission) => void;
}

type WorkspaceTab = 'scope' | 'passive' | 'active' | 'ai_report';

function classifySecurityFinding(finding: RawScanFinding): string {
  const content = `${finding.title} ${finding.category} ${finding.evidence}`.toLowerCase();
  if (/(sql|sqli|database).*(injection)|(injection).*(sql|database)/.test(content)) return 'Injection SQL';
  if (/(cross.site|xss|script injection)/.test(content)) return 'XSS';
  if (/(command|os|shell).*(injection)|(injection).*(command|os|shell)/.test(content)) return 'Injection système';
  if (/(ldap|xpath|template).*(injection)|(injection).*(ldap|xpath|template)/.test(content)) return 'Autre injection';
  if (/(access control|authorization|authorisation|idor|privilege|permission)/.test(content)) return 'Contrôle d’accès';
  if (/(path traversal|directory traversal)/.test(content)) return 'Traversée de chemin';
  return 'Autre constat';
}

export function MissionWorkspace({
  mission,
  token,
  userRole,
  onBack,
  onMissionUpdated,
}: MissionWorkspaceProps) {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('scope');
  const [profiles, setProfiles] = useState<ScanProfileDefinition[]>([]);
  const [selectedProfileId, setSelectedProfileId] = useState<ScanProfileId>('passive_deep');
  const [rateLimitRps, setRateLimitRps] = useState<number>(5);

  const [confirmModalOpen, setConfirmModalOpen] = useState(false);
  const [confirmationText, setConfirmationText] = useState('');
  const [attestedCompliance, setAttestedCompliance] = useState(false);

  const [rawToolType, setRawToolType] = useState<RawScanFinding['sourceTool']>('owasp_zap');
  const [rawImportText, setRawImportText] = useState('');

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [authorizationProof, setAuthorizationProof] = useState<string | null>(null);
  const [reviewNote, setReviewNote] = useState('');
  const [reviewConfirmation, setReviewConfirmation] = useState('');
  const [reviewAttested, setReviewAttested] = useState(false);
  const [blockedEditOpen, setBlockedEditOpen] = useState(false);
  const [editTargetUrl, setEditTargetUrl] = useState(mission.targetUrl);
  const [editAuthorizedDomains, setEditAuthorizedDomains] = useState(mission.authorizedDomains.join('\n'));
  const [editExclusions, setEditExclusions] = useState(mission.exclusions.join('\n'));
  const [editAuthorizationRef, setEditAuthorizationRef] = useState(mission.authorizationRef);
  const [editAuthorizationStartDate, setEditAuthorizationStartDate] = useState(mission.authorizationStartDate ?? '');
  const [editAuthorizationEndDate, setEditAuthorizationEndDate] = useState(mission.authorizationEndDate ?? '');
  const [editProofText, setEditProofText] = useState('');
  const [editAuthorizationRigor, setEditAuthorizationRigor] = useState(mission.authorizationRigor);
  const [editAttested, setEditAttested] = useState(false);
  const [editConfirmation, setEditConfirmation] = useState('');
  const [rawFindingsPage, setRawFindingsPage] = useState(1);
  const rawFindingsPageSize = 10;

  const isReadOnly = userRole === 'client_readonly';
  const isBlocked = !mission.scopeValidation.valid || mission.status === 'bloquee';
  const reviewStatus = mission.authorizationReview?.status ?? 'pending';
  const authorizationWindowActive = isAuthorizationWindowActive(
    mission.authorizationStartDate,
    mission.authorizationEndDate,
  );
  const authorizationWindowInactive = reviewStatus === 'approved' && !authorizationWindowActive;
  const isAuthorizationApproved = reviewStatus === 'approved' && authorizationWindowActive;
  const displayedStatus = !mission.scopeValidation.valid || mission.status === 'bloquee'
    ? 'bloquee'
    : reviewStatus === 'rejected'
      ? 'autorisation_refusee'
      : authorizationWindowInactive
        ? 'autorisation_inactive'
      : !isAuthorizationApproved
        ? 'en_attente_validation'
        : mission.status;
  const canEditAuthorization = isBlocked || reviewStatus === 'rejected' || authorizationWindowInactive;
  const runningScan = mission.scans.find((s) => s.status === 'running');
  const rawFindingsPages = Math.max(1, Math.ceil(mission.rawImportedFindings.length / rawFindingsPageSize));
  const currentRawFindingsPage = Math.min(rawFindingsPage, rawFindingsPages);
  const paginatedRawFindings = mission.rawImportedFindings.slice(
    (currentRawFindingsPage - 1) * rawFindingsPageSize,
    currentRawFindingsPage * rawFindingsPageSize,
  );

  useEffect(() => {
    let cancelled = false;
    apiFetch('/api/scan-profiles', {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => r.json())
      .then((data: { profiles?: ScanProfileDefinition[] }) => {
        if (!cancelled && data.profiles) {
          setProfiles(data.profiles);
        }
      })
      .catch(() => {
        // Ignore silent fetch error
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  // Poll mission while a scan is actively running
  useEffect(() => {
    if (!runningScan) return;
    const timer = setInterval(async () => {
      try {
        const res = await apiFetch(`/api/missions/${mission.id}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        const data = (await res.json()) as { mission?: AuditMission };
        if (res.ok && data.mission) {
          onMissionUpdated(data.mission);
        }
      } catch {
        // ignore transient polling error
      }
    }, 700);
    return () => clearInterval(timer);
  }, [runningScan?.id, mission.id, token, onMissionUpdated]);

  const selectedProfile = profiles.find((p) => p.id === selectedProfileId);

  const handleSelectProfile = (p: ScanProfileDefinition) => {
    setSelectedProfileId(p.id);
    setRateLimitRps(p.defaultRateLimitRps);
  };

  const runPassive = async () => {
    setBusyAction('passive');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await apiFetch(`/api/missions/${mission.id}/passive-recon`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await res.json()) as { mission?: AuditMission; error?: string };
      if (!res.ok || !data.mission) {
        if (data.mission) onMissionUpdated(data.mission);
        setErrorMsg(data.error || 'Échec de la reconnaissance passive.');
      } else {
        onMissionUpdated(data.mission);
        setSuccessMsg('Reconnaissance passive terminée et journalisée.');
      }
    } catch {
      setErrorMsg('Erreur réseau pendant la reconnaissance passive.');
    } finally {
      setBusyAction(null);
    }
  };

  const startConfirmedScan = async () => {
    setBusyAction('scan_start');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await apiFetch(`/api/missions/${mission.id}/scans`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          profileId: selectedProfileId,
          rateLimitRps,
          confirmationText,
          attestedCompliance,
        }),
      });
      const data = (await res.json()) as { mission?: AuditMission; error?: string };
      if (!res.ok || !data.mission) {
        setErrorMsg(data.error || 'Lancement refusé.');
      } else {
        onMissionUpdated(data.mission);
        setConfirmModalOpen(false);
        setConfirmationText('');
        setAttestedCompliance(false);
        setSuccessMsg('Scan confirmé et démarré en sandbox isolée.');
      }
    } catch {
      setErrorMsg('Erreur réseau lors du lancement du scan.');
    } finally {
      setBusyAction(null);
    }
  };

  const triggerKillSwitch = async (scanId: string) => {
    setBusyAction('kill');
    setErrorMsg(null);
    try {
      const res = await apiFetch(`/api/missions/${mission.id}/scans/${scanId}/kill`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await res.json()) as { mission?: AuditMission; error?: string };
      if (res.ok && data.mission) {
        onMissionUpdated(data.mission);
        setSuccessMsg('Arrêt d’urgence exécuté et enregistré dans le journal d’audit.');
      } else {
        setErrorMsg(data.error || 'Erreur lors de l’arrêt d’urgence.');
      }
    } catch {
      setErrorMsg('Erreur réseau lors de l’arrêt d’urgence.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRawFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 1_900_000) {
      setErrorMsg('Le rapport dépasse la limite de 1,9 Mio.');
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      setRawImportText(text);
      setErrorMsg(null);
    } catch {
      setErrorMsg('Impossible de lire le fichier de rapport.');
    }
  };

  const importRawResults = async () => {
    setBusyAction('import');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await apiFetch(`/api/missions/${mission.id}/import-raw`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          rawContent: rawImportText,
          sourceTool: rawToolType,
        }),
      });
      const data = (await res.json()) as {
        mission?: AuditMission;
        importedCount?: number;
        addedCount?: number;
        duplicateCount?: number;
        error?: string;
      };

      if (!res.ok || !data.mission) {
        setErrorMsg(data.error || 'Impossible d’importer les résultats bruts.');
      } else {
        onMissionUpdated(data.mission);
        setSuccessMsg(
          `${data.addedCount ?? data.importedCount ?? 0} nouveau(x) constat(s) ajouté(s), ${data.duplicateCount ?? 0} doublon(s) consolidé(s). ${data.mission.rawImportedFindings.length} constat(s) au total pour l’analyse Gemini.`,
        );
      }
    } catch {
      setErrorMsg('Erreur réseau lors de l’import brut.');
    } finally {
      setBusyAction(null);
    }
  };

  const updateBlockedMission = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusyAction('authorization_update');
    setErrorMsg(null);
    setSuccessMsg(null);
    const authorizedDomains = editAuthorizedDomains.split(/[\n,]+/).map((value) => value.trim()).filter(Boolean);
    const exclusions = editExclusions.split(/[\n,]+/).map((value) => value.trim()).filter(Boolean);
    try {
      const response = await apiFetch(`/api/missions/${mission.id}/authorization`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          targetUrl: editTargetUrl,
          authorizedDomains,
          exclusions,
          authorizationRef: editAuthorizationRef,
          authorizationStartDate: editAuthorizationStartDate,
          authorizationEndDate: editAuthorizationEndDate,
          proofText: editProofText,
          authorizationRigor: editAuthorizationRigor,
          attestedCompliance: editAttested,
          confirmationText: editConfirmation,
        }),
      });
      const data = (await response.json()) as { mission?: AuditMission; error?: string };
      if (data.mission) onMissionUpdated(data.mission);
      if (!response.ok || !data.mission) {
        setErrorMsg(data.error || 'Impossible de corriger la portée.');
        return;
      }
      setBlockedEditOpen(false);
      setEditProofText('');
      setEditAttested(false);
      setEditConfirmation('');
      setSuccessMsg(data.mission.scopeValidation.valid
        ? 'Portée corrigée. La nouvelle preuve est en attente d’examen manuel ; aucune action d’audit n’a été exécutée.'
        : `La correction est enregistrée, mais la mission reste bloquée : ${data.mission.scopeValidation.reason}`);
    } catch {
      setErrorMsg('Erreur réseau pendant la correction de la portée.');
    } finally {
      setBusyAction(null);
    }
  };

  const runAiInterpretation = async () => {
    setBusyAction('ai');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await apiFetch(`/api/missions/${mission.id}/ai-interpret`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await res.json()) as { mission?: AuditMission; error?: string };
      if (!res.ok || !data.mission) {
        setErrorMsg(data.error || 'Erreur lors de l’interprétation IA.');
      } else {
        onMissionUpdated(data.mission);
        setSuccessMsg('Interprétation défensive générée par Gemini et enregistrée.');
      }
    } catch {
      setErrorMsg('Erreur réseau lors de l’appel au module IA.');
    } finally {
      setBusyAction(null);
    }
  };

  const logReportExport = async (format: 'pdf' | 'word' | 'json') => {
    try {
      const response = await apiFetch(`/api/missions/${mission.id}/report-exported`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ format }),
      });
      const data = (await response.json()) as { error?: string };
      if (!response.ok) {
        setErrorMsg(data.error || 'Export refusé par le serveur.');
        return;
      }
      if (format === 'pdf') exportMissionPdf(mission);
      if (format === 'word') exportMissionWordDoc(mission);
      if (format === 'json') exportMissionJsonArchive(mission);
    } catch {
      setErrorMsg('Export annulé : impossible de vérifier la validation de l’autorisation auprès du serveur.');
    }
  };

  const viewAuthorizationProof = async () => {
    setBusyAction('authorization_proof');
    setErrorMsg(null);
    try {
      const response = await apiFetch(`/api/missions/${mission.id}/authorization-proof`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await response.json()) as {
        mission?: AuditMission;
        proofText?: string;
        error?: string;
      };
      if (!response.ok || !data.mission || typeof data.proofText !== 'string') {
        setErrorMsg(data.error || 'Impossible de consulter la preuve.');
        return;
      }
      onMissionUpdated(data.mission);
      setAuthorizationProof(data.proofText);
    } catch {
      setErrorMsg('Erreur réseau pendant la consultation de la preuve.');
    } finally {
      setBusyAction(null);
    }
  };

  const submitAuthorizationReview = async (decision: 'approve' | 'reject') => {
    setBusyAction('authorization_review');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const response = await apiFetch(`/api/missions/${mission.id}/authorization-review`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          decision,
          reviewNote,
          confirmationText: reviewConfirmation,
        }),
      });
      const data = (await response.json()) as { mission?: AuditMission; error?: string };
      if (data.mission) onMissionUpdated(data.mission);
      if (!response.ok || !data.mission) {
        setErrorMsg(data.error || 'La décision de validation a échoué.');
        return;
      }
      setAuthorizationProof(null);
      setReviewNote('');
      setReviewConfirmation('');
      setReviewAttested(false);
      setSuccessMsg(decision === 'approve'
        ? 'Autorisation vérifiée manuellement. Les actions restent soumises aux contrôles de portée.'
        : 'Autorisation refusée ; la mission reste bloquée.');
    } catch {
      setErrorMsg('Erreur réseau pendant la validation manuelle.');
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Mission header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 mb-2 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Toutes les missions</span>
          </button>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
              {mission.clientName}
            </h1>
            <MissionStatusText status={displayedStatus} />
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500">
            <span className="font-mono text-slate-700">{mission.refMission}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-700">{mission.targetUrl}</span>
            <span aria-hidden="true">·</span>
            <span>Autorisation : {mission.authorizationRef}</span>
            <span aria-hidden="true">·</span>
            <span>Valide du {mission.authorizationStartDate || '—'} au {mission.authorizationEndDate || '—'} (UTC)</span>
            <span aria-hidden="true">·</span>
            <span>Consultant : {mission.consultantName}</span>
          </div>
        </div>

      </div>

      {/* Out-of-scope blocking notice */}
      {canEditAuthorization && (
        <div
          role="alert"
          className="p-4 bg-red-50 border border-red-200 rounded-xl flex items-start gap-3 text-red-900"
        >
          <ShieldAlert className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
          <div className="flex-1">
            <div className="text-sm font-semibold">
              {reviewStatus === 'rejected'
                ? 'Autorisation refusée après examen manuel'
                : authorizationWindowInactive
                  ? 'Autorisation inactive pour la date du jour'
                  : 'Mission bloquée par le contrôle de portée'}
            </div>
            <p className="text-xs mt-1">
              {reviewStatus === 'rejected'
                ? mission.authorizationReview?.reviewNote
                : authorizationWindowInactive
                  ? 'Les actions d’audit sont automatiquement bloquées en dehors des dates validées. Corrigez la période à partir du document signé pour demander un nouvel examen.'
                  : mission.scopeValidation.reason}
            </p>
            {!isReadOnly && (
              <button
                type="button"
                onClick={() => {
                  setEditTargetUrl(mission.targetUrl);
                  setEditAuthorizedDomains(mission.authorizedDomains.join('\n'));
                  setEditExclusions(mission.exclusions.join('\n'));
                  setEditAuthorizationRef(mission.authorizationRef);
                  setEditAuthorizationStartDate(mission.authorizationStartDate ?? '');
                  setEditAuthorizationEndDate(mission.authorizationEndDate ?? '');
                  setEditAuthorizationRigor(mission.authorizationRigor);
                  setEditProofText('');
                  setEditAttested(false);
                  setEditConfirmation('');
                  setBlockedEditOpen(true);
                }}
                className="mt-3 inline-flex items-center gap-2 rounded-lg bg-red-900 px-3 py-2 text-xs font-semibold text-white hover:bg-red-800"
              >
                <ShieldCheck className="h-4 w-4" />
                {reviewStatus === 'rejected' || authorizationWindowInactive
                  ? 'Mettre à jour l’autorisation et demander un nouvel examen'
                  : 'Corriger la portée et confirmer'}
              </button>
            )}
          </div>
        </div>
      )}

      {mission.scopeValidation.valid && reviewStatus !== 'approved' && (
        <section className="space-y-4 rounded-xl border border-amber-300 bg-amber-50 p-5 text-amber-950">
          <div>
            <h2 className="text-sm font-semibold">
              {reviewStatus === 'rejected'
                ? 'Autorisation refusée après examen manuel'
                : 'Autorisation en attente de vérification manuelle'}
            </h2>
            <p className="mt-1 text-xs leading-relaxed">
              {reviewStatus === 'rejected'
                ? 'Aucune action d’audit n’est autorisée. Remplacez la preuve ou corrigez la portée pour soumettre une nouvelle demande.'
                : 'La déclaration, la référence et la preuve chiffrée ont été enregistrées, mais cela ne vérifie pas l’authenticité d’une signature. Aucune reconnaissance, import de résultats, analyse IA ou export n’est autorisé avant la décision d’un administrateur.'}
            </p>
          </div>
          {mission.authorizationReview?.reviewerName && (
            <p className="text-xs">
              Dernière décision par {mission.authorizationReview.reviewerName} : {mission.authorizationReview.reviewNote}
            </p>
          )}
          {userRole === 'admin' && reviewStatus === 'pending' && (
            <div className="space-y-3 rounded-lg border border-amber-200 bg-white p-4">
              {authorizationProof === null ? (
                <button
                  type="button"
                  disabled={busyAction === 'authorization_proof'}
                  onClick={() => void viewAuthorizationProof()}
                  className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
                >
                  {busyAction === 'authorization_proof' ? 'Chargement sécurisé…' : 'Consulter la preuve chiffrée'}
                </button>
              ) : (
                <div>
                  <div className="mb-1 text-xs font-medium text-slate-700">
                    Preuve déchiffrée · empreinte {mission.proofEncryptedFingerprint}
                  </div>
                  <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-800">
                    {authorizationProof}
                  </pre>
                </div>
              )}
              {authorizationProof !== null && (
                <>
                  <label className="block text-xs font-medium text-slate-700">
                    Conclusion et motif de l’examen *
                    <textarea
                      required
                      rows={3}
                      value={reviewNote}
                      onChange={(event) => setReviewNote(event.target.value)}
                      placeholder="Vérifiez l’émetteur, la signature, les dates de validité, la cible et la portée autorisée. N’inscrivez pas de données personnelles dans le motif."
                      className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
                    />
                  </label>
                  <label className="flex items-start gap-2 text-xs text-slate-700">
                    <input
                      type="checkbox"
                      checked={reviewAttested}
                      onChange={(event) => setReviewAttested(event.target.checked)}
                      className="mt-0.5"
                    />
                    <span>J’ai examiné la preuve et vérifié la correspondance avec la portée déclarée. Cette décision humaine ne constitue pas une vérification cryptographique de la signature.</span>
                  </label>
                  <label className="block text-xs font-medium text-slate-700">
                    Tapez CONFIRMER pour enregistrer la décision
                    <input
                      required
                      value={reviewConfirmation}
                      onChange={(event) => setReviewConfirmation(event.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-sm"
                    />
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={!reviewAttested || !reviewNote.trim() || reviewConfirmation !== 'CONFIRMER' || busyAction === 'authorization_review'}
                      onClick={() => void submitAuthorizationReview('approve')}
                      className="rounded-lg bg-emerald-700 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
                    >
                      Approuver l’autorisation
                    </button>
                    <button
                      type="button"
                      disabled={!reviewAttested || !reviewNote.trim() || reviewConfirmation !== 'CONFIRMER' || busyAction === 'authorization_review'}
                      onClick={() => void submitAuthorizationReview('reject')}
                      className="rounded-lg bg-red-800 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
                    >
                      Refuser l’autorisation
                    </button>
                  </div>
                </>
              )}
            </div>
          )}
        </section>
      )}

      {isAuthorizationApproved && mission.authorizationReview && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-950">
          Autorisation examinée par {mission.authorizationReview.reviewerName} le{' '}
          {mission.authorizationReview.reviewedAt
            ? new Date(mission.authorizationReview.reviewedAt).toLocaleString('fr-FR')
            : 'date non disponible'}
          . Motif : {mission.authorizationReview.reviewNote}
          <div className="mt-1">
            Cette décision est une revue humaine; l’application ne vérifie pas cryptographiquement la signature.
          </div>
        </div>
      )}

      {errorMsg && (
        <div role="alert" className="p-4 bg-red-50 border border-red-200 rounded-xl text-sm text-red-800">
          {errorMsg}
        </div>
      )}

      {successMsg && (
        <div className="p-4 bg-emerald-50 border border-emerald-200 rounded-xl text-sm text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Segmented Navigation Tabs */}
      <div
        role="tablist"
        aria-label="Modules de la mission"
        className="inline-flex items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg overflow-x-auto max-w-full"
      >
        {(
          [
            { id: 'scope', label: '1. Portée & Autorisation' },
            { id: 'passive', label: '2. Reconnaissance passive' },
            { id: 'active', label: '3. Rapports de scan' },
            { id: 'ai_report', label: '4. Interprétation IA & Rapport' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === tab.id
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: Scope & Authorization */}
      {activeTab === 'scope' && (
        <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-3">
              <div className="text-xs font-medium text-slate-500">Portée déclarée (Scope)</div>
              <div className="text-sm font-mono text-slate-900">
                {mission.authorizedDomains.join(', ')}
              </div>
              <div className="text-xs text-slate-600">
                Exclusions :{' '}
                <span className="font-mono">
                  {mission.exclusions.length > 0 ? mission.exclusions.join(', ') : 'Aucune'}
                </span>
              </div>
            </div>

            <div className="space-y-3">
              <div className="text-xs font-medium text-slate-500">Vérification automatique</div>
              <div className="text-sm text-slate-800">{mission.scopeValidation.reason}</div>
              {mission.scopeValidation.resolvedIps.length > 0 && (
                <div className="text-xs font-mono text-slate-600 tabular-nums">
                  IP publiques résolues : {mission.scopeValidation.resolvedIps.join(', ')}
                </div>
              )}
            </div>
          </div>

          <div className="p-6 space-y-2">
            <div className="flex items-center justify-between gap-4">
              <span className="text-xs font-medium text-slate-500">
                Preuve d’autorisation chiffrée au repos
              </span>
              <span className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-700">
                <Lock className="w-3.5 h-3.5" />
                <span>{mission.proofEncryptedFingerprint}</span>
              </span>
            </div>
            <p className="text-sm text-slate-700 font-mono bg-slate-50 border border-slate-200 rounded-lg p-3">
              {mission.proofSummary}
            </p>
          </div>
        </div>
      )}

      {/* TAB 2: Passive Reconnaissance */}
      {activeTab === 'passive' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Vérifications réseau et HTTP à faible impact
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Analyse DNS/TLS et configuration HTTP ; envoie un GET de lecture puis un OPTIONS sur cette seule URL autorisée. Aucune autre méthode, aucun formulaire et aucun chemin supplémentaire ne sont testés.
              </p>
            </div>
            {!isReadOnly && (
              <button
                type="button"
                disabled={isBlocked || !isAuthorizationApproved || busyAction === 'passive'}
                onClick={() => void runPassive()}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Globe className="w-4 h-4" />
                <span>
                  {busyAction === 'passive'
                    ? 'Collecte en cours…'
                    : mission.passiveRecon
                      ? 'Relancer les vérifications sûres'
                      : 'Lancer les vérifications sûres'}
                </span>
              </button>
            )}
          </div>

          {!isAuthorizationApproved && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950">
              Reconnaissance désactivée jusqu’à l’examen manuel de la preuve par un administrateur.
            </div>
          )}

          <div className="rounded-xl border border-sky-200 bg-sky-50 p-4 text-sm text-sky-950">
            <div className="font-semibold">
              Accessibilité HTTP :{' '}
              {mission.passiveRecon?.http.statusCode
                ? `réponse reçue (HTTP ${mission.passiveRecon.http.statusCode})`
                : mission.passiveRecon?.http.error
                  ? 'échec de connexion observé'
                  : 'non vérifiée'}
            </div>
            <p className="mt-1 text-xs text-sky-900">
              Vérification limitée à la réponse de lecture et aux méthodes annoncées par OPTIONS sur l’URL saisie. Les méthodes annoncées ne sont pas appelées. Ceci ne teste pas la connexion authentifiée, les droits utilisateur ou l’accès aux fonctions privées.
            </p>
            {mission.passiveRecon?.http.optionsStatusCode !== undefined && (
              <div className="mt-3 border-t border-sky-200 pt-2 text-xs">
                <span className="font-semibold">Réponse OPTIONS :</span>{' '}
                HTTP {mission.passiveRecon.http.optionsStatusCode}
                <span className="ml-2 font-semibold">Méthodes annoncées :</span>{' '}
                {mission.passiveRecon.http.advertisedMethods?.join(', ') || 'aucune en-tête Allow observée'}
              </div>
            )}
            {mission.passiveRecon?.http.optionsError && (
              <p className="mt-2 text-xs text-amber-900">
                OPTIONS non concluant : {mission.passiveRecon.http.optionsError}
              </p>
            )}
          </div>

          {mission.passiveRecon && (
            <section className="rounded-xl border border-slate-200 bg-white p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  Constats de configuration observés
                </h3>
                <span className="text-xs text-slate-500">
                  {mission.rawImportedFindings.filter((finding) => finding.sourceTool === 'passive_recon').length} constat(s)
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-600">
                Résultats dérivés du DNS, de TLS et de la réponse à l’unique URL vérifiée. L’analyse HTML est locale : aucun formulaire n’est envoyé et aucun script, ressource ou source map référencé n’est téléchargé.
              </p>
              {mission.rawImportedFindings.filter((finding) => finding.sourceTool === 'passive_recon').length > 0 ? (
                <div className="mt-4 divide-y divide-slate-100">
                  {mission.rawImportedFindings
                    .filter((finding) => finding.sourceTool === 'passive_recon')
                    .map((finding) => (
                      <article key={finding.id} className="space-y-1.5 py-3 first:pt-0 last:pb-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityText severity={
                            finding.rawSeverity === 'High' || finding.rawSeverity === 'Critique'
                              ? 'Élevé'
                              : finding.rawSeverity === 'Medium' || finding.rawSeverity === 'Moyen'
                                ? 'Moyen'
                                : finding.rawSeverity === 'Low' || finding.rawSeverity === 'Faible'
                                  ? 'Faible'
                                  : 'Informatif'
                          } />
                          <span className="text-xs font-semibold text-slate-900">{finding.title}</span>
                          {finding.cveOrCwe && (
                            <span className="text-xs font-mono text-slate-400">{finding.cveOrCwe}</span>
                          )}
                        </div>
                        <p className="text-xs leading-relaxed text-slate-600">{finding.evidence}</p>
                      </article>
                    ))}
                </div>
              ) : (
                <p className="mt-3 text-xs text-slate-600">
                  Aucun constat de configuration généré pour cette réponse. Cela ne signifie pas que l’application est exempte de vulnérabilités.
                </p>
              )}
            </section>
          )}

          {mission.passiveRecon ? (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* DNS & TLS */}
              <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
                <h3 className="text-sm font-semibold text-slate-900">Enregistrements DNS & Certificat TLS</h3>
                <div className="space-y-2 text-xs">
                  <div className="flex justify-between py-1.5 border-b border-slate-100">
                    <span className="text-slate-500">Enregistrements A</span>
                    <span className="font-mono tabular-nums text-slate-900">
                      {mission.passiveRecon.dnsRecords.A.join(', ') || '—'}
                    </span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-slate-100">
                    <span className="text-slate-500">Serveurs NS</span>
                    <span className="font-mono text-slate-900 text-right">
                      {mission.passiveRecon.dnsRecords.NS.slice(0, 2).join(', ') || '—'}
                    </span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-slate-100">
                    <span className="text-slate-500">Serveurs MX</span>
                    <span className="font-mono text-slate-900 text-right">
                      {mission.passiveRecon.dnsRecords.MX.slice(0, 2).join(', ') || '—'}
                    </span>
                  </div>
                  <div className="flex justify-between py-1.5 border-b border-slate-100">
                    <span className="text-slate-500">Certificat TLS</span>
                    <span
                      className={`font-medium ${
                        mission.passiveRecon.tls.valid ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {mission.passiveRecon.tls.valid ? 'Valide' : 'Anomalie / Absent'}
                    </span>
                  </div>
                  {mission.passiveRecon.tls.protocol && (
                    <div className="flex justify-between py-1.5 border-b border-slate-100">
                      <span className="text-slate-500">Protocole & Suite</span>
                      <span className="font-mono text-slate-900">
                        {mission.passiveRecon.tls.protocol} · {mission.passiveRecon.tls.cipher}
                      </span>
                    </div>
                  )}
                  {mission.passiveRecon.tls.daysRemaining !== undefined && (
                    <div className="flex justify-between py-1.5">
                      <span className="text-slate-500">Validité restante</span>
                      <span className="font-mono tabular-nums text-slate-900">
                        {mission.passiveRecon.tls.daysRemaining} jours ({mission.passiveRecon.tls.issuerOrg})
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {/* HTTP Security Headers & Tech */}
              <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900">En-têtes de sécurité HTTP</h3>
                  {mission.passiveRecon.http.statusCode && (
                    <span className="text-xs font-mono tabular-nums text-slate-500">
                      HTTP {mission.passiveRecon.http.statusCode}
                    </span>
                  )}
                </div>

                {mission.passiveRecon.http.error ? (
                  <p className="text-xs text-red-700">{mission.passiveRecon.http.error}</p>
                ) : (
                  <div className="space-y-2 text-xs">
                    {Object.entries(mission.passiveRecon.http.securityHeaders).map(([name, info]) => (
                      <div key={name} className="flex items-center justify-between py-1.5 border-b border-slate-100 gap-3">
                        <span className="font-mono text-slate-700 truncate">{name}</span>
                        <span
                          className={`font-medium shrink-0 ${
                            info.assessment === 'ok'
                              ? 'text-emerald-700'
                              : info.assessment === 'warning'
                                ? 'text-amber-700'
                                : 'text-red-700'
                          }`}
                        >
                          {info.assessment === 'ok'
                            ? 'Présent'
                            : info.assessment === 'warning'
                              ? 'Permissif'
                              : 'Manquant'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {mission.passiveRecon.http.detectedTechnologies.length > 0 && (
                  <div className="pt-2">
                    <div className="text-xs font-medium text-slate-500 mb-2">
                      Technologies détectées passivement
                    </div>
                    <div className="space-y-1 text-xs text-slate-700">
                      {mission.passiveRecon.http.detectedTechnologies.map((t, i) => (
                        <div key={i} className="font-mono">
                          {t.name} <span className="text-slate-400">({t.category})</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="bg-white border border-slate-200 rounded-xl p-10 text-center text-sm text-slate-600">
              Aucune collecte passive exécutée pour cette mission.
            </div>
          )}
        </div>
      )}

      {/* TAB 3: External Reports & Findings */}
      {activeTab === 'active' && (
        <div className="space-y-6">
          <div className="rounded-xl border border-amber-300 bg-amber-50 p-5 text-sm text-amber-950">
            <div className="font-semibold">Importer des rapports de scanners externes</div>
            <p className="mt-1 text-xs leading-relaxed">
              Cette application ne lance pas Nmap, ZAP ou Nikto. Ses vérifications intégrées se limitent à DNS/TLS et à une lecture bornée de l’URL autorisée ; pour les tests applicatifs, importez le rapport d’un outil exécuté séparément avec l’autorisation requise. L’absence de résultat signifie « non évalué », jamais « vulnérabilité absente ».
            </p>
            <p className="mt-2 text-xs leading-relaxed">
              Les rapports importés sont analysés à des fins défensives uniquement : aucun payload d’injection SQL/XSS/commande, contournement actif d’authentification, scan intrusif en production, maintien d’accès clandestin ou évasion de détection ne sera fourni.
            </p>
          </div>

          {/* Running Scan Monitor with Kill Switch */}
          {runningScan && (
            <div className="bg-white border border-sky-200 rounded-xl p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-slate-900">
                    Exécution signalée en cours : {runningScan.profileLabel}
                  </div>
                  <div className="text-xs text-slate-600 mt-0.5 font-mono">
                    Ancien état enregistré : le processus de scan n’est pas disponible dans cette version.
                  </div>
                </div>
              </div>
            </div>
          )}

          {!isReadOnly && (
            <div className="rounded-xl border border-slate-200 bg-white p-5 text-xs text-slate-700">
              Les vérifications automatiques intégrées sont volontairement limitées à DNS/TLS, un GET de lecture et un OPTIONS sur l’URL explicitement autorisée (onglet précédent). Aucun formulaire, autre verbe HTTP, autre chemin ni test d’authentification n’est tenté. Pour des résultats applicatifs, importez le rapport d’un outil utilisé séparément dans le cadre autorisé.
            </div>
          )}

          {/* Raw Tool Output Import (Nmap / OWASP ZAP / Nikto / testssl) */}
          {!isReadOnly && (
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">
                    Rapports de tests applicatifs
                  </h2>
                  <p className="mt-1 text-xs text-slate-600">
                    Importez une sortie JSON ou XML issue d’un outil réellement exécuté sur la cible autorisée. Les constats similaires sont consolidés entre les imports ; les détails connus (preuve, confiance, recommandation et emplacements) sont transmis à Gemini. La provenance du fichier n’est pas vérifiée par l’application : confirmez vous-même l’outil, la cible et l’autorisation avant l’import.
                  </p>
                </div>

              </div>

              <div className="flex flex-wrap items-center gap-3">
                <select
                  aria-label="Outil source"
                  value={rawToolType}
                  onChange={(e) => setRawToolType(e.target.value as RawScanFinding['sourceTool'])}
                  className="px-3 py-2 text-xs bg-white border border-slate-200 rounded-lg"
                >
                  <option value="owasp_zap">OWASP ZAP (JSON)</option>
                  <option value="nmap">Nmap (XML)</option>
                  <option value="nikto">Nikto (JSON)</option>
                  <option value="testssl">testssl.sh (JSON)</option>
                </select>

                <label className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-sky-700 bg-sky-50 border border-sky-200 rounded-lg hover:bg-sky-100 cursor-pointer">
                  <Upload className="w-3.5 h-3.5" />
                  <span>Importer fichier .json / .xml</span>
                  <input type="file" accept=".json,.xml,.txt" onChange={handleRawFileUpload} className="sr-only" />
                </label>
              </div>

              <textarea
                rows={4}
                value={rawImportText}
                onChange={(e) => setRawImportText(e.target.value)}
                placeholder="Collez ici le contenu JSON (OWASP ZAP, Nikto, testssl.sh) ou XML (Nmap)… (maximum 1,9 Mio)"
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600"
              />

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={!isAuthorizationApproved || !rawImportText.trim() || busyAction === 'import'}
                  onClick={() => void importRawResults()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  <FileCode2 className="w-3.5 h-3.5" />
                  <span>Normaliser et ajouter à la mission</span>
                </button>
              </div>
            </div>
          )}

          {/* Scan Execution History */}
          {mission.scans.length > 0 && (
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950">
                Ces anciennes entrées ne prouvent pas qu’un scanner a réellement été exécuté. Leur provenance n’est pas vérifiée.
              </div>
              <h3 className="text-sm font-semibold text-slate-900">Anciennes entrées de scan — non vérifiées</h3>
              <div className="divide-y divide-slate-200">
                {mission.scans.map((s) => (
                  <div key={s.id} className="py-3 space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-900">{s.profileLabel}</span>
                      <span className="font-medium text-amber-800">
                        Statut historique non vérifié
                      </span>
                    </div>
                    <div className="text-xs text-slate-500">
                      Confirmation déclarée par {s.confirmedBy} le{' '}
                      <span className="font-mono tabular-nums">{s.confirmationTimestamp}</span>
                    </div>
                    {s.rawOutputSummary && (
                      <pre className="mt-2 text-xs font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded-lg p-3 whitespace-pre-wrap">
                        {s.rawOutputSummary}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: AI Interpretation & Report */}
      {activeTab === 'ai_report' && (
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Interprétation IA défensive et export de rapport
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                {mission.rawImportedFindings.length} observation(s) technique(s) collectée(s). L’IA priorise les risques, repère les faux positifs et propose des corrections sans code d’exploitation.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              {!isReadOnly && (
                <button
                  type="button"
                  disabled={!isAuthorizationApproved || mission.rawImportedFindings.length === 0 || busyAction === 'ai'}
                  onClick={() => void runAiInterpretation()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>
                    {busyAction === 'ai'
                      ? 'Analyse IA en cours…'
                      : mission.aiInterpretation
                        ? 'Ré-analyser avec l’IA'
                        : 'Analyser avec l’IA'}
                  </span>
                </button>
              )}

              <button
                type="button"
                disabled={!isAuthorizationApproved}
                onClick={() => void logReportExport('pdf')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>PDF</span>
              </button>

              <button
                type="button"
                disabled={!isAuthorizationApproved}
                onClick={() => void logReportExport('word')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Word (.doc)</span>
              </button>

              <button
                type="button"
                disabled={!isAuthorizationApproved}
                onClick={() => void logReportExport('json')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                <FileCode2 className="w-3.5 h-3.5" />
                <span>Archive JSON</span>
              </button>
            </div>
          </div>

          {busyAction === 'ai' && (
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4 animate-pulse">
              <div className="h-5 bg-slate-100 rounded w-1/3" />
              <div className="h-4 bg-slate-100 rounded w-full" />
              <div className="h-4 bg-slate-100 rounded w-5/6" />
            </div>
          )}

          {mission.aiInterpretation && busyAction !== 'ai' && (
            <div className="space-y-6">
              {/* Executive Summary */}
              <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 className="text-base font-semibold text-slate-900">Résumé exécutif</h3>
                  <div className="flex items-center gap-3">
                    <span className="text-xs text-slate-500">Risque global :</span>
                    <SeverityText severity={mission.aiInterpretation.overallRiskLevel} />
                  </div>
                </div>
                <p className="text-sm text-slate-700 leading-relaxed">
                  {mission.aiInterpretation.executiveSummary}
                </p>
                {mission.aiInterpretation.keyPriorities.length > 0 && (
                  <div className="pt-3 border-t border-slate-100">
                    <div className="text-xs font-semibold text-slate-900 mb-2">
                      Priorités de remédiation
                    </div>
                    <ol className="list-decimal list-inside space-y-1.5 text-sm text-slate-700">
                      {mission.aiInterpretation.keyPriorities.map((p, idx) => (
                        <li key={idx}>{p}</li>
                      ))}
                    </ol>
                  </div>
                )}
                <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs leading-relaxed text-amber-950">
                  {includeSafetyBoundaries(mission.aiInterpretation.complianceNote)}
                </div>
                {(mission.aiInterpretation.verificationPlan?.length ?? 0) > 0 && (
                  <div className="pt-3 border-t border-slate-100">
                    <div className="text-xs font-semibold text-slate-900 mb-2">
                      Vérifications recommandées — à réaliser manuellement
                    </div>
                    <ol className="list-decimal list-inside space-y-1.5 text-sm text-slate-700">
                      {mission.aiInterpretation.verificationPlan?.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ol>
                    <p className="mt-2 text-xs text-slate-500">
                      Ces suggestions ne sont pas exécutées par l’application. Respectez la période, la portée et les exclusions validées.
                    </p>
                  </div>
                )}
              </div>

              {/* Prioritized Findings */}
              <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
                {mission.aiInterpretation.findings.map((finding, idx) => (
                  <div key={`${finding.findingId}-${idx}`} className="p-6 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-3">
                        <SeverityText severity={finding.severity} />
                        <span className="text-xs font-mono tabular-nums text-slate-500">
                          CVSS {finding.cvssEstimate.toFixed(1)}
                        </span>
                        {finding.isLikelyFalsePositive && (
                          <span className="text-xs font-medium text-amber-700">
                            Faux positif probable
                          </span>
                        )}
                      </div>
                      <span className="text-xs font-mono text-slate-400">{finding.findingId}</span>
                    </div>

                    <h4 className="text-sm font-semibold text-slate-900">{finding.title}</h4>
                    <p className="text-sm text-slate-700">{finding.plainLanguageImpact}</p>
                    <p className="text-xs text-slate-500">{finding.justification}</p>

                    {finding.isLikelyFalsePositive && finding.falsePositiveReason && (
                      <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg text-xs text-amber-900">
                        Analyse de faux positif : {finding.falsePositiveReason}
                      </div>
                    )}

                    <div className="pt-2 space-y-2">
                      <div className="text-xs font-semibold text-emerald-800">
                        Recommandation défensive
                      </div>
                      <p className="text-sm text-slate-700">{finding.defensiveRemediation}</p>
                      {finding.configurationExample && (
                        <pre className="p-3 bg-slate-900 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto">
                          {finding.configurationExample}
                        </pre>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Raw Observations Annex */}
          {mission.rawImportedFindings.length > 0 && (
            <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200">
                <h3 className="text-sm font-semibold text-slate-900">
                  Annexe technique : observations brutes normalisées ({mission.rawImportedFindings.length})
                </h3>
                <p className="mt-1 text-xs text-slate-600">
                  Injections identifiées dans les rapports importés :{' '}
                  {mission.rawImportedFindings.filter((finding) =>
                    finding.sourceTool !== 'passive_recon' &&
                    classifySecurityFinding(finding).includes('Injection'),
                  ).length}
                  . Sans rapport réel, ce contrôle reste non évalué.
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                      <th className="py-2.5 px-4">ID</th>
                      <th className="py-2.5 px-4">Source</th>
                      <th className="py-2.5 px-4">Famille</th>
                      <th className="py-2.5 px-4">Constat</th>
                      <th className="py-2.5 px-4">Cible / Port</th>
                      <th className="py-2.5 px-4">Preuve et détails du rapport</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {paginatedRawFindings.map((r) => (
                      <tr key={r.id}>
                        <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{r.id}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{r.sourceTool}</td>
                        <td className="py-2.5 px-4 text-slate-700 whitespace-nowrap">{classifySecurityFinding(r)}</td>
                        <td className="py-2.5 px-4 font-medium text-slate-900">{r.title}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{r.portOrPath}</td>
                        <td className="py-2.5 px-4 text-slate-600">
                          <div>{r.evidence}</div>
                          {r.confidence && <div className="mt-1 text-slate-500">Confiance source : {r.confidence}</div>}
                          {r.sourceRecommendation && <div className="mt-1 text-emerald-800">Piste du scanner : {r.sourceRecommendation}</div>}
                          {(r.affectedLocations?.length ?? 0) > 0 && (
                            <div className="mt-1 font-mono text-slate-500">
                              Emplacements : {r.affectedLocations?.join(', ')}
                            </div>
                          )}
                          {(r.references?.length ?? 0) > 0 && (
                            <div className="mt-1 break-all text-sky-700">
                              Références : {r.references?.join(', ')}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="px-4 pb-4">
                <Pagination
                  currentPage={currentRawFindingsPage}
                  totalPages={rawFindingsPages}
                  onPageChange={setRawFindingsPage}
                  pageSize={rawFindingsPageSize}
                  totalItems={mission.rawImportedFindings.length}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {blockedEditOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="blocked-edit-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
        >
          <form
            onSubmit={(event) => void updateBlockedMission(event)}
            className="max-h-[90vh] w-full max-w-2xl space-y-4 overflow-y-auto rounded-xl border border-slate-200 bg-white p-6 shadow-xl"
          >
            <div className="flex items-start gap-3">
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-700" />
              <div>
                <h2 id="blocked-edit-title" className="text-base font-semibold text-slate-900">
                  Corriger la portée et confirmer
                </h2>
                <p className="mt-1 text-xs text-slate-600">
                  Le serveur revérifie le domaine, les exclusions et les IP résolues. Une correction invalide reste bloquée. La preuve actuelle n’est pas récupérable : fournissez à nouveau la preuve réelle.
                </p>
              </div>
            </div>

            <label className="block text-xs font-medium text-slate-700">
              URL cible *
              <input
                required
                value={editTargetUrl}
                onChange={(event) => setEditTargetUrl(event.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-sm"
              />
            </label>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block text-xs font-medium text-slate-700">
                Domaines autorisés *
                <textarea
                  required
                  rows={3}
                  value={editAuthorizedDomains}
                  onChange={(event) => setEditAuthorizedDomains(event.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-sm"
                />
              </label>
              <label className="block text-xs font-medium text-slate-700">
                Exclusions
                <textarea
                  rows={3}
                  value={editExclusions}
                  onChange={(event) => setEditExclusions(event.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-sm"
                />
              </label>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block text-xs font-medium text-slate-700">
                Référence d’autorisation *
                <input
                  required
                  value={editAuthorizationRef}
                  onChange={(event) => setEditAuthorizationRef(event.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-xs font-medium text-slate-700">
                Type de preuve *
                <select
                  value={editAuthorizationRigor}
                  onChange={(event) => setEditAuthorizationRigor(event.target.value as AuditMission['authorizationRigor'])}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
                >
                  <option value="signed_document">Document signé</option>
                  <option value="owner_email">Email du propriétaire</option>
                  <option value="honor_attestation">Attestation sur l’honneur</option>
                </select>
              </label>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block text-xs font-medium text-slate-700">
                Début de validité *
                <input
                  required
                  type="date"
                  value={editAuthorizationStartDate}
                  onChange={(event) => setEditAuthorizationStartDate(event.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
                />
              </label>
              <label className="block text-xs font-medium text-slate-700">
                Fin de validité *
                <input
                  required
                  type="date"
                  min={editAuthorizationStartDate || undefined}
                  value={editAuthorizationEndDate}
                  onChange={(event) => setEditAuthorizationEndDate(event.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
                />
              </label>
            </div>
            <label className="block text-xs font-medium text-slate-700">
              Preuve d’autorisation actuelle *
              <textarea
                required
                rows={4}
                value={editProofText}
                onChange={(event) => setEditProofText(event.target.value)}
                placeholder="Collez le texte réel de l’autorisation couvrant la portée corrigée."
                className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
              />
            </label>
            <label className="flex items-start gap-2 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={editAttested}
                onChange={(event) => setEditAttested(event.target.checked)}
                className="mt-0.5"
              />
              <span>Je confirme que cette autorisation couvre la cible et la portée ci-dessus.</span>
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Tapez CONFIRMER *
              <input
                required
                value={editConfirmation}
                onChange={(event) => setEditConfirmation(event.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-sm"
              />
            </label>
            <div className="flex justify-end gap-3">
              <button
                type="button"
                onClick={() => setBlockedEditOpen(false)}
                className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700"
              >
                Annuler
              </button>
              <button
                type="submit"
                disabled={!editAttested || editConfirmation.trim().toUpperCase() !== 'CONFIRMER' || busyAction === 'authorization_update'}
                className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
              >
                {busyAction === 'authorization_update' ? 'Vérification…' : 'Enregistrer et revalider'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Explicit Confirmation Modal ("CONFIRMER") */}
      {confirmModalOpen && selectedProfile && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-scan-title"
          className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
        >
          <div className="bg-white border border-slate-200 rounded-xl max-w-lg w-full p-6 space-y-5 shadow-xl">
            <div className="flex items-start gap-3">
              <Radar className="w-5 h-5 text-sky-700 shrink-0 mt-0.5" />
              <div>
                <h2 id="confirm-scan-title" className="text-base font-semibold text-slate-900">
                  Confirmation explicite avant exécution
                </h2>
                <p className="text-xs text-slate-600 mt-1">
                  Vérifiez le récapitulatif ci-dessous. Cette confirmation horodatée sera inscrite au journal d’audit.
                </p>
              </div>
            </div>

            <div className="bg-slate-50 border border-slate-200 rounded-lg p-4 space-y-2 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Cible :</span>
                <span className="font-mono font-medium text-slate-900">{mission.targetUrl}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Portée autorisée :</span>
                <span className="font-mono text-slate-800">{mission.authorizedDomains.join(', ')}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Profil :</span>
                <span className="font-medium text-slate-900">{selectedProfile.label}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Risque / Durée :</span>
                <span className="text-slate-800">
                  {selectedProfile.riskLevel} · {selectedProfile.estimatedDuration}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Débit maximal :</span>
                <span className="font-mono tabular-nums text-slate-800">{rateLimitRps} req/s</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Horodatage :</span>
                <span className="font-mono tabular-nums text-slate-800">
                  {new Date().toLocaleString('fr-FR')}
                </span>
              </div>
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={attestedCompliance}
                onChange={(e) => setAttestedCompliance(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-slate-900 focus:ring-sky-600"
              />
              <span>
                Je confirme disposer d’une autorisation explicite valide ({mission.authorizationRef}) couvrant exclusivement cette portée.
              </span>
            </label>

            <div>
              <label htmlFor="confirmPhrase" className="block text-xs font-medium text-slate-700 mb-1.5">
                Tapez <span className="font-mono font-semibold">CONFIRMER</span> pour autoriser le lancement :
              </label>
              <input
                id="confirmPhrase"
                value={confirmationText}
                onChange={(e) => setConfirmationText(e.target.value)}
                placeholder="CONFIRMER"
                className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600"
              />
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => {
                  setConfirmModalOpen(false);
                  setConfirmationText('');
                  setAttestedCompliance(false);
                }}
                className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer"
              >
                Annuler
              </button>
              <button
                type="button"
                disabled={
                  !attestedCompliance ||
                  confirmationText.trim().toUpperCase() !== 'CONFIRMER' ||
                  busyAction === 'scan_start'
                }
                onClick={() => void startConfirmedScan()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>Confirmer et lancer</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
