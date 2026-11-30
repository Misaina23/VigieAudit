import { useState, type ChangeEvent, type FormEvent } from 'react';
import { ArrowLeft, FileText, Lock, ShieldCheck, Upload } from 'lucide-react';
import type { AuditMission, AuthorizationRigor } from '../../shared/types/audit';
import { apiFetch } from '../lib/api';

interface MissionCreationViewProps {
  token: string;
  defaultConsultantName: string;
  onCancel: () => void;
  onCreated: (mission: AuditMission) => void;
}

export function MissionCreationView({
  token,
  defaultConsultantName,
  onCancel,
  onCreated,
}: MissionCreationViewProps) {
  const [clientName, setClientName] = useState('');
  const [consultantName, setConsultantName] = useState(defaultConsultantName);
  const [targetUrl, setTargetUrl] = useState('');
  const [authorizedDomainsText, setAuthorizedDomainsText] = useState('');
  const [exclusionsText, setExclusionsText] = useState('');
  const [authorizationRigor, setAuthorizationRigor] =
    useState<AuthorizationRigor>('signed_document');
  const [authorizationRef, setAuthorizationRef] = useState('');
  const [authorizationStartDate, setAuthorizationStartDate] = useState('');
  const [authorizationEndDate, setAuthorizationEndDate] = useState('');
  const [proofText, setProofText] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [attestedCompliance, setAttestedCompliance] = useState(false);
  const [confirmationText, setConfirmationText] = useState('');

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      setErrorMsg('Le fichier texte dépasse la limite de 1 Mio.');
      e.target.value = '';
      return;
    }
    if (!(file.type.startsWith('text/') || /\.(txt|md|eml)$/i.test(file.name))) {
      setErrorMsg('Seuls les fichiers texte .txt, .md ou .eml sont lus. Pour un PDF, collez manuellement le passage pertinent.');
      e.target.value = '';
      return;
    }
    setUploadedFileName(file.name);
    try {
      const content = await file.text();
      if (!content.trim()) {
        setErrorMsg('Le fichier ne contient aucun texte exploitable comme preuve.');
        return;
      }
      setProofText(content);
      setErrorMsg(null);
    } catch {
      setErrorMsg('Impossible de lire ce fichier texte.');
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);

    const authorizedDomains = authorizedDomainsText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const exclusions = exclusionsText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    if (!attestedCompliance) {
      setErrorMsg('Vous devez confirmer disposer d’une autorisation explicite valide.');
      setSubmitting(false);
      return;
    }
    if (confirmationText.trim().toUpperCase() !== 'CONFIRMER') {
      setErrorMsg('Tapez CONFIRMER pour valider la création de la mission.');
      setSubmitting(false);
      return;
    }

    try {
      const res = await apiFetch('/api/missions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          clientName,
          consultantName,
          targetUrl,
          authorizedDomains,
          exclusions,
          authorizationRigor,
          authorizationRef,
          authorizationStartDate,
          authorizationEndDate,
          proofText,
        }),
      });
      const data = (await res.json()) as { mission?: AuditMission; error?: string };
      if (!res.ok || !data.mission) {
        setErrorMsg(data.error || 'Impossible d’enregistrer la mission.');
        setSubmitting(false);
        return;
      }
      onCreated(data.mission);
    } catch {
      setErrorMsg('Erreur réseau lors de la validation de la portée.');
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 mb-2 cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Retour aux missions</span>
          </button>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Nouvelle mission et déclaration d’autorisation
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Toute cible est vérifiée côté serveur par rapport à la portée déclarée. Les preuves sont chiffrées au repos (AES-256-GCM).
          </p>
        </div>

      </div>

      {errorMsg && (
        <div
          role="alert"
          className="p-4 bg-red-50 border border-red-200 rounded-xl text-sm text-red-800"
        >
          {errorMsg}
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200"
      >
        {/* Section 1: Cible & Portée */}
        <div className="p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              1. Identification de la cible et périmètre (Scope)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Le serveur bloquera strictement toute analyse si l’URL cible ne correspond pas aux domaines autorisés ou touche une exclusion.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="clientName" className="block text-xs font-medium text-slate-700 mb-1.5">
                Organisation cliente *
              </label>
              <input
                id="clientName"
                required
                value={clientName}
                onChange={(e) => setClientName(e.target.value)}
                placeholder="Ex. Banque Centrale / Société X"
                className="w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
            </div>

            <div>
              <label htmlFor="consultantName" className="block text-xs font-medium text-slate-700 mb-1.5">
                Consultant auditeur *
              </label>
              <input
                id="consultantName"
                required
                value={consultantName}
                onChange={(e) => setConsultantName(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
            </div>
          </div>

          <div>
            <label htmlFor="targetUrl" className="block text-xs font-medium text-slate-700 mb-1.5">
              URL cible principale *
            </label>
            <input
              id="targetUrl"
              type="url"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://portail.client.mg"
              className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="authorizedDomains" className="block text-xs font-medium text-slate-700 mb-1.5">
                Domaines / sous-domaines autorisés *
              </label>
              <textarea
                id="authorizedDomains"
                required
                rows={3}
                value={authorizedDomainsText}
                onChange={(e) => setAuthorizedDomainsText(e.target.value)}
                placeholder="client.mg, *.client.mg"
                className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
              <p className="mt-1 text-xs text-slate-500">Séparés par des virgules ou retours à la ligne.</p>
            </div>

            <div>
              <label htmlFor="exclusions" className="block text-xs font-medium text-slate-700 mb-1.5">
                Exclusions explicites (facultatif)
              </label>
              <textarea
                id="exclusions"
                rows={3}
                value={exclusionsText}
                onChange={(e) => setExclusionsText(e.target.value)}
                placeholder="/paiement, admin.client.mg"
                className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
              <p className="mt-1 text-xs text-slate-500">Chemins ou sous-domaines exclus de l’audit.</p>
            </div>
          </div>
        </div>

        {/* Section 2: Preuve d'autorisation */}
        <div className="p-6 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                2. Preuve d’autorisation explicite
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                La preuve est chiffrée côté serveur et reste à examiner. La sélection « document signé » ne valide pas l’authenticité de sa signature.
              </p>
            </div>
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 shrink-0">
              <Lock className="w-3.5 h-3.5 text-emerald-600" />
              <span>Chiffrement AES-256-GCM</span>
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="rigor" className="block text-xs font-medium text-slate-700 mb-1.5">
                Niveau de preuve retenu *
              </label>
              <select
                id="rigor"
                value={authorizationRigor}
                onChange={(e) => setAuthorizationRigor(e.target.value as AuthorizationRigor)}
                className="w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              >
                <option value="signed_document">Lettre de mission / Contrat signé</option>
                <option value="owner_email">Email formel du propriétaire du domaine</option>
                <option value="honor_attestation">Attestation sur l’honneur (test interne)</option>
              </select>
            </div>

            <div>
              <label htmlFor="authRef" className="block text-xs font-medium text-slate-700 mb-1.5">
                Référence du mandat / contrat *
              </label>
              <input
                id="authRef"
                required
                value={authorizationRef}
                onChange={(e) => setAuthorizationRef(e.target.value)}
                placeholder="Ex. LETTRE-MISSION-2026-014"
                className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="block text-xs font-medium text-slate-700">
              Début de validité de l’autorisation *
              <input
                required
                type="date"
                value={authorizationStartDate}
                onChange={(event) => setAuthorizationStartDate(event.target.value)}
                className="mt-1 w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700">
              Fin de validité de l’autorisation *
              <input
                required
                type="date"
                min={authorizationStartDate || undefined}
                value={authorizationEndDate}
                onChange={(event) => setAuthorizationEndDate(event.target.value)}
                className="mt-1 w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
              />
            </label>
            <p className="md:col-span-2 text-xs text-slate-500">
              Les dates doivent correspondre au document signé. Les actions seront bloquées avant le début et après la fin de cette période (jours inclus, selon la date UTC).
            </p>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label htmlFor="proofText" className="block text-xs font-medium text-slate-700">
                Texte réel de l’autorisation ou extrait à examiner *
              </label>
              <label className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 hover:text-sky-900 cursor-pointer">
                <Upload className="w-3.5 h-3.5" />
                <span>Lire un fichier texte (TXT, MD, EML)</span>
                <input
                  type="file"
                  accept=".txt,.md,.eml,text/*"
                  onChange={handleFileUpload}
                  className="sr-only"
                />
              </label>
            </div>

            {uploadedFileName && (
              <div className="mb-2 inline-flex items-center gap-1.5 text-xs text-slate-600">
                <FileText className="w-3.5 h-3.5 text-sky-600" />
                <span>Fichier sélectionné : {uploadedFileName}</span>
              </div>
            )}

            <textarea
              id="proofText"
              required
              rows={4}
              value={proofText}
              onChange={(e) => setProofText(e.target.value)}
              placeholder="Collez le texte réel de l’email, du mandat signé ou de l’attestation. Le vérificateur doit comparer ce contenu à la portée déclarée…"
              className="w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
            />
          </div>
        </div>

        {/* Section 3: Confirmation explicite ("CONFIRMER") */}
        <div className="p-6 space-y-5 bg-slate-50/40 rounded-xl border border-slate-200">
          <div className="flex items-start gap-3">
            <ShieldCheck className="w-5 h-5 text-sky-700 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Soumission pour examen manuel
              </h2>
              <p className="text-xs text-slate-600 mt-1">
                Cette confirmation horodatée soumet la mission à un administrateur. La preuve devra être examinée manuellement avant toute reconnaissance, import de résultats, analyse IA ou export.
              </p>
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
              Je confirme disposer d’une autorisation explicite valide ({authorizationRef || 'référence non renseignée'}) couvrant exclusivement cette portée.
            </span>
          </label>

          <div>
            <label htmlFor="confirmPhrase" className="block text-xs font-medium text-slate-700 mb-1.5">
              Tapez <span className="font-mono font-semibold">CONFIRMER</span> pour soumettre la demande :
            </label>
            <input
              id="confirmPhrase"
              value={confirmationText}
              onChange={(e) => setConfirmationText(e.target.value)}
              placeholder="CONFIRMER"
              className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-sky-600"
              disabled={submitting}
            />
          </div>
        </div>

        {/* Footer actions */}
        <div className="px-6 py-4 bg-slate-50/60 flex items-center justify-end gap-3 rounded-b-xl">
          <button
            type="button"
            onClick={onCancel}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer"
          >
            Annuler
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>{submitting ? 'Vérification de portée en cours…' : 'Soumettre à l’examen manuel'}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
