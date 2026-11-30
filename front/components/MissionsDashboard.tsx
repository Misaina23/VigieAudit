import { useEffect, useMemo, useState } from 'react';
import { ArrowRight, Plus, Search, Shield } from 'lucide-react';
import type { AuditMission, MissionStatus, UserRole } from '../../shared/types/audit';
import { isAuthorizationWindowActive } from '../../shared/authorizationWindow';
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
    currentPage * PAGE_SIZE
  );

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
    <div className="divide-y divide-slate-100">
      {[1, 2, 3].map((row) => (
        <div key={row} className="px-5 py-4 flex items-center justify-between gap-4 animate-pulse">
          <div className="h-4 bg-slate-100 rounded w-1/4" />
          <div className="h-4 bg-slate-100 rounded w-1/3" />
          <div className="h-4 bg-slate-100 rounded w-1/6" />
        </div>
      ))}
    </div>
  ) : filteredMissions.length === 0 ? (
    <div className="px-6 py-14 text-center max-w-md mx-auto">
      <div className="w-11 h-11 rounded-lg bg-slate-100 text-slate-700 flex items-center justify-center mx-auto">
        <Shield className="w-5 h-5" />
      </div>
      <h2 className="mt-4 text-base font-semibold text-slate-900">
        {missions.length === 0
          ? 'Aucune mission d’audit enregistrée'
          : 'Aucune mission ne correspond aux filtres'}
      </h2>
      <p className="mt-1.5 text-sm text-slate-600">
        {missions.length === 0
          ? 'Déclarez une cible, sa portée autorisée et sa preuve d’autorisation pour démarrer une reconnaissance passive ou un scan encadré.'
          : 'Modifiez votre recherche ou réinitialisez le filtre de statut.'}
      </p>
      {missions.length === 0 && userRole !== 'client_readonly' && (
        <button
          type="button"
          onClick={onCreateNew}
          className="mt-5 inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          <span>Créer une mission autorisée</span>
        </button>
      )}
    </div>
  ) : (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
              <th className="py-3 px-4 whitespace-nowrap">Référence</th>
              <th className="py-3 px-4">Client & Consultant</th>
              <th className="py-3 px-4">Cible & Portée</th>
              <th className="py-3 px-4 whitespace-nowrap">Statut</th>
              <th className="py-3 px-4 whitespace-nowrap">Mise à jour</th>
              <th className="py-3 px-4 text-right whitespace-nowrap">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-sm">
            {paginatedMissions.map((mission) => (
              <tr
                key={mission.id}
                onClick={() => onSelectMission(mission.id)}
                className="hover:bg-slate-50 transition-colors cursor-pointer"
              >
                <td className="py-3 px-4 font-mono text-xs font-medium text-slate-900 tabular-nums whitespace-nowrap">
                  {mission.refMission}
                </td>
                <td className="py-3 px-4">
                  <div className="font-medium text-slate-900">{mission.clientName}</div>
                  <div className="text-xs text-slate-500 mt-0.5">
                    {mission.consultantName} · Réf. {mission.authorizationRef}
                  </div>
                </td>
                <td className="py-3 px-4">
                  <div className="font-mono text-xs text-slate-800">{mission.targetUrl}</div>
                  <div className="text-xs text-slate-500 mt-0.5">
                    Portée : {mission.authorizedDomains.join(', ')}
                    {mission.exclusions.length > 0 && ` · Excl. ${mission.exclusions.join(', ')}`}
                  </div>
                </td>
                <td className="py-3 px-4 whitespace-nowrap">
                  <MissionStatusText status={getDisplayStatus(mission)} />
                </td>
                <td className="py-3 px-4 text-xs text-slate-500 font-mono tabular-nums whitespace-nowrap">
                  {formatDate(mission.updatedAt)}
                </td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectMission(mission.id);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 hover:text-sky-900 cursor-pointer whitespace-nowrap"
                  >
                    <span>Ouvrir</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pagination
        currentPage={currentPage}
        totalPages={totalPages}
        onPageChange={setPage}
        pageSize={PAGE_SIZE}
        totalItems={filteredMissions.length}
      />
    </div>
  );

  return (
    <div className="space-y-8">
      {/* Page Title & Primary Summary */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 text-balance">
            Missions d’audit de sécurité web
          </h1>
          <p className="mt-1.5 text-sm text-slate-600 max-w-2xl">
            Orchestration encadrée par vérification d’autorisation, contrôle strict de portée et interprétation défensive.
          </p>
        </div>
        {userRole !== 'client_readonly' && (
          <button
            type="button"
            onClick={onCreateNew}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-600"
          >
            <Plus className="w-4 h-4" />
            <span>Nouvelle mission</span>
          </button>
        )}
      </div>

      {/* 4-column flat KPI strip separated by hairline dividers */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Missions enregistrées</div>
          <div className="mt-2 text-2xl font-semibold text-slate-900 tabular-nums font-mono">
            {counts.total}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">En cours d’analyse</div>
          <div className="mt-2 text-2xl font-semibold text-sky-700 tabular-nums font-mono">
            {counts.en_cours}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Rapports terminés</div>
          <div className="mt-2 text-2xl font-semibold text-emerald-700 tabular-nums font-mono">
            {counts.terminee}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Bloquées hors portée</div>
          <div className="mt-2 text-2xl font-semibold text-red-700 tabular-nums font-mono">
            {counts.bloquee}
          </div>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div
          role="tablist"
          aria-label="Filtrer les missions par statut"
          className="inline-flex items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg overflow-x-auto"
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
              { id: 'autorisation_inactive', label: 'Autorisation inactive', count: counts.autorisation_inactive },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={filter === tab.id}
              onClick={() => setFilter(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                filter === tab.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label} ({tab.count})
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Rechercher client, domaine, réf…"
            aria-label="Rechercher une mission"
            className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-sky-600 focus:ring-1 focus:ring-sky-600"
          />
        </div>
      </div>

      {/* Missions Table / Loading / Empty State */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        {tableContent}
      </div>
    </div>
  );
}
