import { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Plus,
  Search,
  Shield,
} from 'lucide-react';
import type { AuditMission, MissionStatus, UserRole } from '@shared/types/audit';
import { isAuthorizationWindowActive } from '@shared/authorizationWindow';
import { computeMissionSecurityPosture } from '@shared/owaspCatalog';
import { MissionStatusText } from './StatusIndicator';
import { Pagination } from './Pagination';

interface MissionsDashboardProps {
  missions: AuditMission[];
  loading: boolean;
  userRole: UserRole;
  onSelectMission: (missionId: string) => void;
  onCreateNew: () => void;
}

type FilterTab = 'all' | MissionStatus;

function getDisplayStatus(mission: AuditMission): MissionStatus {
  if (!mission.scopeValidation.valid || mission.status === 'bloquee') return 'bloquee';
  if (mission.authorizationReview?.status === 'rejected') return 'autorisation_refusee';
  if (mission.authorizationReview?.status !== 'approved') return 'en_attente_validation';
  if (!isAuthorizationWindowActive(mission.authorizationStartDate, mission.authorizationEndDate)) {
    return 'autorisation_inactive';
  }
  return mission.status;
}

export function MissionsDashboard({
  missions,
  loading,
  userRole,
  onSelectMission,
  onCreateNew,
}: MissionsDashboardProps) {
  const [filter, setFilter] = useState<FilterTab>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 10;

  const counts = useMemo(() => {
    return {
      total: missions.length,
      en_cours: missions.filter((m) => getDisplayStatus(m) === 'en_cours').length,
      planifiee: missions.filter((m) => getDisplayStatus(m) === 'planifiee').length,
      terminee: missions.filter((m) => getDisplayStatus(m) === 'terminee').length,
      bloquee: missions.filter((m) => getDisplayStatus(m) === 'bloquee').length,
      en_attente_validation: missions.filter((m) => getDisplayStatus(m) === 'en_attente_validation').length,
      autorisation_refusee: missions.filter((m) => getDisplayStatus(m) === 'autorisation_refusee').length,
      autorisation_inactive: missions.filter((m) => getDisplayStatus(m) === 'autorisation_inactive').length,
    };
  }, [missions]);

  const filteredMissions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return missions.filter((m) => {
      if (filter !== 'all' && getDisplayStatus(m) !== filter) return false;
      if (!q) return true;
      return (
        m.clientName.toLowerCase().includes(q) ||
        m.targetUrl.toLowerCase().includes(q) ||
        m.refMission.toLowerCase().includes(q) ||
        m.authorizationRef.toLowerCase().includes(q)
      );
    });
  }, [missions, filter, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredMissions.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const paginatedMissions = filteredMissions.slice(
    (currentPage - 1) * PAGE_SIZE,
    currentPage * PAGE_SIZE,
  );

  const summaryMetrics = [
    { label: 'Missions enregistrées', value: counts.total, tone: 'text-white' },
    { label: 'En cours d’analyse', value: counts.en_cours, tone: 'text-blue-400' },
    { label: 'Rapports terminés', value: counts.terminee, tone: 'text-emerald-400' },
    { label: 'Bloquées hors portée', value: counts.bloquee, tone: 'text-red-400' },
  ];

  useEffect(() => {
    setPage(1);
  }, [filter, searchQuery]);

  const formatDate = (iso: string) => {
    try {
      return new Intl.DateTimeFormat('fr-FR', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  };

  const tableContent = loading ? (
    <div className="divide-y divide-slate-800/80">
      {[1, 2, 3].map((row) => (
        <div key={row} className="flex items-center justify-between gap-4 px-5 py-4 animate-pulse">
          <div className="h-4 w-1/4 rounded bg-slate-800" />
          <div className="h-4 w-1/3 rounded bg-slate-800" />
          <div className="h-4 w-1/6 rounded bg-slate-800" />
        </div>
      ))}
    </div>
  ) : filteredMissions.length === 0 ? (
    <div className="mx-auto max-w-md px-6 py-14 text-center">
      <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-slate-800 bg-[#0b101b] text-slate-400">
        <Shield className="h-5 w-5" />
      </div>
      <h2 className="mt-4 font-display text-base font-semibold text-white">
        {missions.length === 0
          ? 'Aucune mission d’audit enregistrée'
          : 'Aucune mission ne correspond aux filtres'}
      </h2>
      <p className="mt-1.5 text-sm text-slate-400">
        {missions.length === 0
          ? 'Déclarez une cible, sa portée autorisée et sa preuve d’autorisation pour démarrer.'
          : 'Modifiez votre recherche ou réinitialisez le filtre de statut.'}
      </p>
      {missions.length === 0 && userRole !== 'client_readonly' && (
        <button
          type="button"
          onClick={onCreateNew}
          className="mt-5 inline-flex cursor-pointer items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>Créer une mission autorisée</span>
        </button>
      )}
    </div>
  ) : (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 bg-[#0b101b] text-xs font-medium text-slate-400">
              <th className="whitespace-nowrap px-4 py-2.5">Référence</th>
              <th className="px-4 py-2.5">Client & Consultant</th>
              <th className="px-4 py-2.5">Cible & Portée</th>
              <th className="whitespace-nowrap px-4 py-2.5">Statut</th>
              <th className="whitespace-nowrap px-4 py-2.5">Posture</th>
              <th className="whitespace-nowrap px-4 py-2.5">Mise à jour</th>
              <th className="whitespace-nowrap px-4 py-2.5 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80 text-sm">
            {paginatedMissions.map((mission) => {
              const posture = computeMissionSecurityPosture(mission);
              const gradeTone =
                posture.grade === 'A'
                  ? 'border-emerald-500/40 bg-emerald-950/60 text-emerald-300'
                  : posture.grade === 'B'
                    ? 'border-blue-500/40 bg-blue-950/60 text-blue-300'
                    : posture.grade === 'C'
                      ? 'border-amber-500/40 bg-amber-950/60 text-amber-300'
                      : 'border-red-500/40 bg-red-950/60 text-red-300';
              return (
                <tr
                  key={mission.id}
                  onClick={() => onSelectMission(mission.id)}
                  className="cursor-pointer transition-colors hover:bg-[#131c2e]/70"
                >
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium tabular-nums text-slate-300">
                    {mission.refMission}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-white">{mission.clientName}</div>
                    <div className="mt-0.5 text-xs text-slate-400">
                      {mission.consultantName} · Réf. {mission.authorizationRef}
                    </div>
                  </td>
                  <td className="max-w-sm px-4 py-3">
                    <div className="truncate font-mono text-xs text-slate-200">{mission.targetUrl}</div>
                    <div className="mt-0.5 truncate text-xs text-slate-400">
                      Portée : {mission.authorizedDomains.join(', ')}
                      {mission.exclusions.length > 0 && ` · Excl. ${mission.exclusions.join(', ')}`}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <MissionStatusText status={getDisplayStatus(mission)} />
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    {posture.totalFindings > 0 || posture.owaspEvaluatedCount > 0 ? (
                      <div className="flex items-center gap-2 text-xs">
                        <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono font-semibold tabular-nums ${gradeTone}`}>
                          {posture.grade} · {posture.score}
                        </span>
                        <span className="text-slate-400 tabular-nums">
                          {posture.activeFindings} actif(s)
                        </span>
                      </div>
                    ) : (
                      <span className="text-xs text-slate-500">—</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums text-slate-400">
                    {formatDate(mission.updatedAt)}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectMission(mission.id);
                      }}
                      className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-blue-400 hover:text-blue-300 whitespace-nowrap"
                    >
                      <span>Ouvrir</span>
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="px-4 pb-4">
        <Pagination
          currentPage={currentPage}
          totalPages={totalPages}
          onPageChange={setPage}
          pageSize={PAGE_SIZE}
          totalItems={filteredMissions.length}
        />
      </div>
    </div>
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-1">
        <h1 className="text-balance font-display text-2xl font-semibold tracking-tight text-white">
          Missions d’audit de sécurité web
        </h1>
        <p className="text-sm text-slate-400">
          Suivi des portées validées, vérifications passives, constats importés et rapports de conformité.
        </p>
      </div>

      {/* Unified 4-column metric bar (single elevation, hairline dividers) */}
      <section
        aria-label="Résumé des missions"
        className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 rounded-lg border border-slate-800 bg-[#0e1420]"
      >
        {summaryMetrics.map((metric) => (
          <div key={metric.label} className="px-5 py-4">
            <div className="text-xs font-medium text-slate-400">{metric.label}</div>
            <div className={`mt-2 font-mono text-2xl font-semibold tracking-tight tabular-nums ${metric.tone}`}>
              {loading ? <span className="inline-block h-7 w-10 animate-pulse rounded bg-slate-800" /> : metric.value}
            </div>
          </div>
        ))}
      </section>

      {/* Filters & Search Toolbar */}
      <section className="space-y-3">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div
            role="tablist"
            aria-label="Filtrer les missions par statut"
            className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#0b101b] p-1"
          >
            {(
              [
                { id: 'all', label: 'Toutes', count: counts.total },
                { id: 'en_attente_validation', label: 'À valider', count: counts.en_attente_validation },
                { id: 'planifiee', label: 'Planifiées', count: counts.planifiee },
                { id: 'en_cours', label: 'En cours', count: counts.en_cours },
                { id: 'terminee', label: 'Terminées', count: counts.terminee },
                { id: 'bloquee', label: 'Bloquées', count: counts.bloquee },
                { id: 'autorisation_refusee', label: 'Refusées', count: counts.autorisation_refusee },
                { id: 'autorisation_inactive', label: 'Inactives', count: counts.autorisation_inactive },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={filter === tab.id}
                onClick={() => setFilter(tab.id)}
                className={`cursor-pointer rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  filter === tab.id
                    ? 'bg-[#162033] text-white border border-slate-700/80'
                    : 'text-slate-400 border border-transparent hover:text-slate-200'
                }`}
              >
                {tab.label} <span className="font-mono tabular-nums text-slate-500">({tab.count})</span>
              </button>
            ))}
          </div>

          <div className="relative w-full lg:w-72 shrink-0">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Rechercher client, cible, réf…"
              aria-label="Rechercher une mission"
              className="w-full rounded-md border border-slate-800 bg-[#0b101b] py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>
        </div>
      </section>

      {/* High-density data grid */}
      <section aria-label="Liste des missions" className="overflow-hidden rounded-lg border border-slate-800 bg-[#0e1420]">
        {tableContent}
      </section>
    </div>
  );
}
