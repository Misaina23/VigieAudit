import { useEffect, useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldAlert } from 'lucide-react';
import type { AuditChainVerification, AuditLogEntry } from '@shared/types/audit';
import { apiFetch } from '../lib/api';
import { Pagination } from './Pagination';

interface AuditLogViewProps {
  token: string;
}

export function AuditLogView({ token }: AuditLogViewProps) {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const pageSize = 4;
  const totalPages = Math.max(1, Math.ceil(logs.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const paginatedLogs = logs.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  const loadLogs = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await apiFetch('/api/audit-logs', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await res.json()) as {
        logs?: AuditLogEntry[];
        verification?: AuditChainVerification;
        error?: string;
      };
      if (!res.ok) {
        setErrorMsg(data.error || 'Impossible de charger le journal d’audit.');
      } else {
        setLogs(data.logs ?? []);
        setPage(1);
        setVerification(data.verification ?? null);
      }
    } catch {
      setErrorMsg('Erreur réseau lors du chargement du journal.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadLogs();
  }, [token]);

  const formatTs = (iso: string) => {
    try {
      return new Intl.DateTimeFormat('fr-FR', {
        dateStyle: 'short',
        timeStyle: 'medium',
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-white">
            Journal d’audit immuable
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Stockage append-only chaîné par empreintes SHA-256 : chaque action, autorisation, confirmation ou arrêt d’urgence est infalsifiable.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadLogs()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#0e1420] border border-slate-700/80 rounded-lg hover:bg-slate-800 hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Vérifier l’intégrité SHA-256</span>
        </button>
      </div>

      {verification && (
        <div
          className={`p-4 border rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
            verification.valid
              ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
              : 'bg-red-950/40 border-red-500/40 text-red-200'
          }`}
        >
          <div className="flex items-start gap-3">
            {verification.valid ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
            )}
            <div>
              <div className="text-sm font-semibold">
                {verification.valid
                  ? `Chaîne cryptographique intègre (${verification.totalEntries} entrée(s) vérifiée(s))`
                  : `Rupture d’intégrité détectée à l’entrée #${verification.brokenAtSeq}`}
              </div>
              <div className="text-xs font-mono mt-0.5 opacity-80 break-all">
                Dernière empreinte : {verification.latestHash}
              </div>
            </div>
          </div>
          <div className="text-xs font-mono tabular-nums opacity-80 whitespace-nowrap">
            Vérifié : {formatTs(verification.verifiedAt)}
          </div>
        </div>
      )}

      {errorMsg && (
        <div className="p-4 bg-red-950/50 border border-red-500/40 rounded-lg text-sm text-red-200">
          {errorMsg}
        </div>
      )}

      <div className="bg-[#0e1420] border border-slate-800 rounded-lg overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-3 animate-pulse">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-4 bg-slate-800 rounded w-full" />
            ))}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0b101b] text-xs font-medium text-slate-400">
                  <th className="py-3 px-4 whitespace-nowrap">#</th>
                  <th className="py-3 px-4 whitespace-nowrap">Horodatage</th>
                  <th className="py-3 px-4">Acteur & Rôle</th>
                  <th className="py-3 px-4 whitespace-nowrap">Événement</th>
                  <th className="py-3 px-4">Cible & Détails</th>
                  <th className="py-3 px-4 whitespace-nowrap">Empreinte SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {paginatedLogs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-[#131c2e]/70">
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {String(entry.seq).padStart(4, '0')}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                      {formatTs(entry.timestamp)}
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-white">{entry.actorName}</div>
                      <div className="text-slate-400">{entry.actorRole}</div>
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-blue-300 whitespace-nowrap">
                      {entry.action}
                    </td>
                    <td className="py-3 px-4 max-w-md">
                      <div className="font-mono text-slate-200 truncate">{entry.target}</div>
                      <div className="text-slate-400 mt-0.5">{entry.details}</div>
                      {entry.authorizationRef && (
                        <div className="text-slate-500 mt-0.5 font-mono">
                          Réf. autorisation : {entry.authorizationRef}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                      {entry.hash.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {!loading && logs.length > 0 && (
          <div className="px-4 pb-4">
            <Pagination
              currentPage={currentPage}
              totalPages={totalPages}
              onPageChange={setPage}
              pageSize={pageSize}
              totalItems={logs.length}
            />
          </div>
        )}
      </div>
    </div>
  );
}
