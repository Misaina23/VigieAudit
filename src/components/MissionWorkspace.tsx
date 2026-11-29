import { useEffect, useState, type ChangeEvent } from 'react';
import {
  AlertOctagon,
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
} from '../types/audit';
import {
  exportMissionJsonArchive,
  exportMissionPdf,
  exportMissionWordDoc,
} from '../utils/reportGenerator';
import { MissionStatusText, SeverityText } from './StatusIndicator';

interface MissionWorkspaceProps {
  mission: AuditMission;
  token: string;
  userRole: UserRole;
  onBack: () => void;
  onMissionUpdated: (mission: AuditMission) => void;
}

type WorkspaceTab = 'scope' | 'passive' | 'active' | 'ai_report';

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

  const isReadOnly = userRole === 'client_readonly';
  const isBlocked = !mission.scopeValidation.valid || mission.status === 'bloquee';
  const runningScan = mission.scans.find((s) => s.status === 'running');

  useEffect(() => {
    let cancelled = false;
    fetch('/api/scan-profiles', {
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
        const res = await fetch(`/api/missions/${mission.id}`, {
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
      const res = await fetch(`/api/missions/${mission.id}/passive-recon`, {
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
      const res = await fetch(`/api/missions/${mission.id}/scans`, {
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
      const res = await fetch(`/api/missions/${mission.id}/scans/${scanId}/kill`, {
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
    const text = await file.text();
    setRawImportText(text);
  };

  const importRawResults = async (useReferenceSample: boolean) => {
    setBusyAction('import');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await fetch(`/api/missions/${mission.id}/import-raw`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          rawContent: rawImportText,
          sourceTool: rawToolType,
          useReferenceSample,
        }),
      });
      const data = (await res.json()) as {
        mission?: AuditMission;
        importedCount?: number;
        error?: string;
      };
      if (!res.ok || !data.mission) {
        setErrorMsg(data.error || 'Impossible d’importer les résultats bruts.');
      } else {
        onMissionUpdated(data.mission);
        setSuccessMsg(
          `${data.importedCount ?? 0} observation(s) brute(s) normalisée(s) et prête(s) pour l’analyse IA.`,
        );
      }
    } catch {
      setErrorMsg('Erreur réseau lors de l’import brut.');
    } finally {
      setBusyAction(null);
    }
  };

  const runAiInterpretation = async () => {
    setBusyAction('ai');
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await fetch(`/api/missions/${mission.id}/ai-interpret`, {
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
    if (format === 'pdf') exportMissionPdf(mission);
    if (format === 'word') exportMissionWordDoc(mission);
    if (format === 'json') exportMissionJsonArchive(mission);

    try {
      await fetch(`/api/missions/${mission.id}/report-exported`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ format }),
      });
    } catch {
      // non-blocking log call
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Kill Switch Banner */}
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
            <MissionStatusText status={mission.status} />
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500">
            <span className="font-mono text-slate-700">{mission.refMission}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-700">{mission.targetUrl}</span>
            <span aria-hidden="true">·</span>
            <span>Autorisation : {mission.authorizationRef}</span>
            <span aria-hidden="true">·</span>
            <span>Consultant : {mission.consultantName}</span>
          </div>
        </div>

        {runningScan && !isReadOnly && (
          <button
            type="button"
            onClick={() => void triggerKillSwitch(runningScan.id)}
            disabled={busyAction === 'kill'}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-red-600 rounded-lg hover:bg-red-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <AlertOctagon className="w-4 h-4" />
            <span>Arrêt d’urgence (Kill Switch)</span>
          </button>
        )}
      </div>

      {/* Out-of-scope blocking notice */}
      {isBlocked && (
        <div
          role="alert"
          className="p-4 bg-red-50 border border-red-200 rounded-xl flex items-start gap-3 text-red-900"
        >
          <ShieldAlert className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
          <div>
            <div className="text-sm font-semibold">Mission bloquée par le contrôle de portée</div>
            <p className="text-xs mt-1">{mission.scopeValidation.reason}</p>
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
            { id: 'active', label: '3. Scan actif & Imports' },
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
                Reconnaissance passive sans interaction intrusive
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                Interroge les enregistrements DNS publics, inspecte le certificat SSL/TLS et analyse les en-têtes HTTP de sécurité.
              </p>
            </div>
            {!isReadOnly && (
              <button
                type="button"
                disabled={isBlocked || busyAction === 'passive'}
                onClick={() => void runPassive()}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Globe className="w-4 h-4" />
                <span>
                  {busyAction === 'passive'
                    ? 'Collecte en cours…'
                    : mission.passiveRecon
                      ? 'Actualiser la reconnaissance'
                      : 'Lancer la reconnaissance passive'}
                </span>
              </button>
            )}
          </div>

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

      {/* TAB 3: Active Scan Orchestrator & Raw Imports */}
      {activeTab === 'active' && (
        <div className="space-y-6">
          {/* Running Scan Monitor with Kill Switch */}
          {runningScan && (
            <div className="bg-white border border-sky-200 rounded-xl p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-slate-900">
                    Exécution en cours : {runningScan.profileLabel}
                  </div>
                  <div className="text-xs text-slate-600 mt-0.5 font-mono">
                    {runningScan.currentStep} · Sandbox {runningScan.containerSandboxId} · {runningScan.rateLimitRps} req/s max
                  </div>
                </div>
                {!isReadOnly && (
                  <button
                    type="button"
                    onClick={() => void triggerKillSwitch(runningScan.id)}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-red-600 rounded-lg hover:bg-red-700 cursor-pointer shrink-0"
                  >
                    <AlertOctagon className="w-4 h-4" />
                    <span>Arrêt d’urgence</span>
                  </button>
                )}
              </div>
              <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
                <div
                  className="bg-sky-600 h-full transition-all duration-300"
                  style={{ width: `${runningScan.progress}%` }}
                />
              </div>
            </div>
          )}

          {/* Profile Selection */}
          {!isReadOnly && (
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Profils de scan encadrés (validation serveur)
                </h2>
                <p className="mt-1 text-xs text-slate-600">
                  Aucune commande arbitraire n’est acceptée. Chaque lancement exige un récapitulatif et la confirmation « CONFIRMER ».
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {profiles.map((p) => {
                  const selected = p.id === selectedProfileId;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => handleSelectProfile(p)}
                      className={`text-left p-4 rounded-xl border transition-colors cursor-pointer ${
                        selected
                          ? 'border-sky-600 bg-sky-50/40'
                          : 'border-slate-200 bg-white hover:bg-slate-50'
                      }`}
                    >
                      <div className="text-sm font-semibold text-slate-900">{p.label}</div>
                      <div className="mt-1.5 text-xs text-slate-500">
                        Risque : <span className="font-medium text-slate-800">{p.riskLevel}</span> ·{' '}
                        <span className="font-mono tabular-nums">{p.estimatedDuration}</span>
                      </div>
                      <p className="mt-2 text-xs text-slate-600 leading-relaxed">{p.description}</p>
                    </button>
                  );
                })}
              </div>

              {selectedProfile && (
                <div className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="flex items-center gap-4">
                    <label htmlFor="rpsInput" className="text-xs font-medium text-slate-700 whitespace-nowrap">
                      Limitation de débit (req/s) :
                    </label>
                    <input
                      id="rpsInput"
                      type="range"
                      min={1}
                      max={selectedProfile.maxRateLimitRps}
                      value={rateLimitRps}
                      onChange={(e) => setRateLimitRps(Number(e.target.value))}
                      className="w-36 accent-slate-900"
                    />
                    <span className="text-xs font-mono tabular-nums font-semibold text-slate-900">
                      {rateLimitRps} req/s
                    </span>
                  </div>

                  <button
                    type="button"
                    disabled={isBlocked || Boolean(runningScan)}
                    onClick={() => setConfirmModalOpen(true)}
                    className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Play className="w-4 h-4" />
                    <span>Préparer le lancement</span>
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Raw Tool Output Import (Nmap / OWASP ZAP / Nikto / testssl) */}
          {!isReadOnly && (
            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">
                    Import de résultats bruts (Nmap, OWASP ZAP, Nikto, testssl.sh)
                  </h2>
                  <p className="mt-1 text-xs text-slate-600">
                    Importez une sortie JSON ou XML issue de vos conteneurs scanners pour normalisation et interprétation IA.
                  </p>
                </div>

                <button
                  type="button"
                  disabled={busyAction === 'import'}
                  onClick={() => void importRawResults(true)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Charger un jeu de référence OWASP ZAP
                </button>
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
                placeholder="Collez ici le contenu JSON (OWASP ZAP, Nikto, testssl.sh) ou XML (Nmap)…"
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600"
              />

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={!rawImportText.trim() || busyAction === 'import'}
                  onClick={() => void importRawResults(false)}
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
              <h3 className="text-sm font-semibold text-slate-900">Historique des exécutions</h3>
              <div className="divide-y divide-slate-200">
                {mission.scans.map((s) => (
                  <div key={s.id} className="py-3 space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-900">{s.profileLabel}</span>
                      <span className="font-mono text-slate-600">
                        {s.status === 'completed'
                          ? 'Terminé'
                          : s.status === 'aborted'
                            ? 'Interrompu (Kill Switch)'
                            : 'En cours'}{' '}
                        · {s.rateLimitRps} req/s
                      </span>
                    </div>
                    <div className="text-xs text-slate-500">
                      Confirmé par {s.confirmedBy} le{' '}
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
                  disabled={mission.rawImportedFindings.length === 0 || busyAction === 'ai'}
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
                onClick={() => void logReportExport('pdf')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>PDF</span>
              </button>

              <button
                type="button"
                onClick={() => void logReportExport('word')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Word (.doc)</span>
              </button>

              <button
                type="button"
                onClick={() => void logReportExport('json')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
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
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                      <th className="py-2.5 px-4">ID</th>
                      <th className="py-2.5 px-4">Source</th>
                      <th className="py-2.5 px-4">Constat</th>
                      <th className="py-2.5 px-4">Cible / Port</th>
                      <th className="py-2.5 px-4">Preuve technique</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {mission.rawImportedFindings.map((r) => (
                      <tr key={r.id}>
                        <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{r.id}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{r.sourceTool}</td>
                        <td className="py-2.5 px-4 font-medium text-slate-900">{r.title}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{r.portOrPath}</td>
                        <td className="py-2.5 px-4 text-slate-600">{r.evidence}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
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
