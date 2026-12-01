import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock3,
  Plus,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type { AuditMission, MissionStatus, UserRole } from '@shared/types/audit';
import { isAuthorizationWindowActive } from '@shared/authorizationWindow';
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
  const summaryCards = [
    { label: 'Missions enregistrées', value: counts.total, icon: Shield, tone: 'text-slate-700', tile: 'bg-slate-100' },
    { label: 'En cours d’analyse', value: counts.en_cours, icon: Activity, tone: 'text-[#a95335]', tile: 'bg-[#fbefe7]' },
    { label: 'Rapports terminés', value: counts.terminee, icon: CheckCircle2, tone: 'text-[#55724f]', tile: 'bg-[#edf2e8]' },
    { label: 'Bloquées hors portée', value: counts.bloquee, icon: ShieldAlert, tone: 'text-[#a44942]', tile: 'bg-[#f7ece8]' },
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
    <div className="divide-y divide-slate-100">
      {[1, 2, 3].map((row) => (
        <div key={row} className="flex items-center justify-between gap-4 px-5 py-5 animate-pulse sm:px-7">
          <div className="h-4 w-1/4 rounded-lg bg-slate-100" />
          <div className="h-4 w-1/3 rounded-lg bg-slate-100" />
          <div className="h-4 w-1/6 rounded-lg bg-slate-100" />
        </div>
      ))}
    </div>
  ) : filteredMissions.length === 0 ? (
    <div className="mx-auto max-w-md px-6 py-16 text-center">
      <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-[#f8eee5] text-[#a95335] ring-1 ring-[#ecd5c3]">
        <Shield className="h-6 w-6" />
      </div>
      <h2 className="mt-5 text-lg font-bold text-slate-900">
        {missions.length === 0
          ? 'Aucune mission d’audit enregistrée'
          : 'Aucune mission ne correspond aux filtres'}
      </h2>
      <p className="mt-2 text-sm leading-6 text-slate-500">
        {missions.length === 0
          ? 'Déclarez une cible, sa portée autorisée et sa preuve d’autorisation pour démarrer une reconnaissance passive ou un scan encadré.'
          : 'Modifiez votre recherche ou réinitialisez le filtre de statut.'}
      </p>
      {missions.length === 0 && userRole !== 'client_readonly' && (
        <button
          type="button"
          onClick={onCreateNew}
          className="mt-6 inline-flex cursor-pointer items-center gap-2 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-slate-900/10 transition-all hover:-translate-y-0.5 hover:bg-slate-800"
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
            <tr className="border-b border-slate-200/80 bg-slate-50/80 text-[10px] font-bold uppercase tracking-[0.12em] text-slate-400">
              <th className="whitespace-nowrap px-5 py-4 sm:px-6">Référence</th>
              <th className="px-5 py-4 sm:px-6">Client & Consultant</th>
              <th className="px-5 py-4 sm:px-6">Cible & Portée</th>
              <th className="whitespace-nowrap px-5 py-4 sm:px-6">Statut</th>
              <th className="whitespace-nowrap px-5 py-4 sm:px-6">Mise à jour</th>
              <th className="whitespace-nowrap px-5 py-4 text-right sm:px-6">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 text-sm">
            {paginatedMissions.map((mission) => (
              <tr
                key={mission.id}
                onClick={() => onSelectMission(mission.id)}
                className="cursor-pointer transition-colors hover:bg-[#faf6ef]"
              >
                <td className="whitespace-nowrap px-5 py-4.5 sm:px-6">
                  <span className="rounded-lg bg-slate-100 px-2.5 py-1.5 font-mono text-[11px] font-semibold tabular-nums text-slate-700">
                    {mission.refMission}
                  </span>
                </td>
                <td className="px-5 py-4.5 sm:px-6">
                  <div className="font-semibold text-slate-800">{mission.clientName}</div>
                  <div className="mt-1 text-[11px] text-slate-400">
                    {mission.consultantName} · Réf. {mission.authorizationRef}
                  </div>
                </td>
                <td className="max-w-sm px-5 py-4.5 sm:px-6">
                  <div className="truncate font-mono text-xs font-medium text-slate-700">{mission.targetUrl}</div>
                  <div className="mt-1 truncate text-[11px] text-slate-400">
                    Portée : {mission.authorizedDomains.join(', ')}
                    {mission.exclusions.length > 0 && ` · Excl. ${mission.exclusions.join(', ')}`}
                  </div>
                </td>
                <td className="whitespace-nowrap px-5 py-4.5 sm:px-6">
                  <MissionStatusText status={getDisplayStatus(mission)} />
                </td>
                <td className="whitespace-nowrap px-5 py-4.5 font-mono text-[11px] tabular-nums text-slate-500">
                  {formatDate(mission.updatedAt)}
                </td>
                <td className="whitespace-nowrap px-5 py-4.5 text-right sm:px-6">
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectMission(mission.id);
                    }}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-2 text-xs font-bold text-[#a95335] transition-colors hover:bg-[#f8eee5] hover:text-[#823f2b]"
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
    <div className="space-y-7 sm:space-y-9">
      <section className="relative isolate overflow-hidden rounded-[26px] border border-[#e6dfd3] bg-[#fcfaf5] px-5 py-6 shadow-[0_12px_36px_rgba(48,46,36,0.045)] sm:px-8 sm:py-8">
        <div className="pointer-events-none absolute -right-20 -top-32 -z-10 h-80 w-80 rounded-full bg-[#eed8c5]/65 blur-3xl" />
        <div className="pointer-events-none absolute right-40 top-20 -z-10 h-36 w-36 rounded-full bg-[#e5e9d8]/70 blur-3xl" />
        <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
          <div className="max-w-3xl">
            <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-[#e8d5c4] bg-[#f8eee5] px-3 py-1.5 text-[10px] font-bold uppercase tracking-[0.16em] text-[#8d4a30]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#b76543] shadow-[0_0_0_3px_rgba(183,101,67,0.14)]" />
              Espace d’audit autorisé
            </div>
            <h1 className="text-balance font-display text-2xl font-bold tracking-tight text-[#252921] sm:text-3xl">
            Missions d’audit de sécurité web
            </h1>
            <p className="mt-2.5 max-w-2xl text-sm leading-6 text-slate-600 sm:text-[15px]">
              Pilotez vos audits depuis un espace unique, avec contrôle de portée et validation d’autorisation à chaque étape.
            </p>
          </div>
          <div className="flex items-center gap-2 self-start rounded-xl border border-[#e6dfd3] bg-[#fffdf8]/85 px-3.5 py-2.5 text-xs font-medium text-slate-500 shadow-sm lg:self-auto">
            <Clock3 className="h-4 w-4 text-slate-400" />
            <span>Vue d’ensemble</span>
          </div>
        </div>
      </section>

      <section aria-label="Résumé des missions" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {summaryCards.map((card, index) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="group relative overflow-hidden rounded-2xl border border-[#e6dfd3] bg-[#fffdf9] p-5 shadow-[0_5px_18px_rgba(48,46,36,0.025)] transition-all duration-200 hover:-translate-y-0.5 hover:border-[#d4c8b7] hover:shadow-[0_12px_28px_rgba(48,46,36,0.075)]"
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-xs font-semibold text-slate-500">{card.label}</p>
                  <p className={`mt-4 font-mono text-3xl font-semibold tracking-tight tabular-nums ${card.tone}`}>
                    {loading ? <span className="inline-block h-9 w-12 animate-pulse rounded-lg bg-slate-100" /> : card.value}
                  </p>
                </div>
                <span className={`flex h-11 w-11 items-center justify-center rounded-[14px] ${card.tile} ${card.tone} transition-transform duration-200 group-hover:scale-105`}>
                  <Icon className="h-5 w-5" strokeWidth={1.8} />
                </span>
              </div>
              <div className="mt-5 flex items-center justify-between border-t border-[#eee9e0] pt-3">
                <span className="text-[11px] text-slate-400">Indicateur global</span>
                <span className={`h-1.5 w-1.5 rounded-full ${index === 3 ? 'bg-[#b76543]' : 'bg-[#c6beaf]'}`} />
              </div>
            </div>
          );
        })}
      </section>

      <section className="space-y-4">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div>
            <h2 className="font-display text-lg font-bold tracking-tight text-slate-900">Suivi des missions</h2>
            <p className="mt-1 text-xs text-slate-500">Filtrez par statut ou recherchez une cible, un client ou une référence.</p>
          </div>
          <div className="relative w-full xl:max-w-sm">
            <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Rechercher une mission…"
              aria-label="Rechercher une mission"
              className="w-full rounded-xl border border-[#e2dbcf] bg-[#fffdf9] py-3 pl-10 pr-4 text-sm text-slate-900 shadow-sm outline-none transition-all placeholder:text-slate-400 focus:border-[#bc7955] focus:ring-4 focus:ring-[#ead4c3]/65"
            />
          </div>
        </div>
        <div
          role="tablist"
          aria-label="Filtrer les missions par statut"
          className="flex flex-wrap gap-1.5 rounded-2xl border border-slate-200/80 bg-white p-2 shadow-sm"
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
              className={`cursor-pointer rounded-xl px-3 py-2 text-xs font-semibold transition-all ${
                filter === tab.id
                  ? 'bg-[#343c31] text-[#fffdf8] shadow-md shadow-[#343c31]/10'
                  : 'text-slate-500 hover:bg-[#f3efe7] hover:text-[#343c31]'
              }`}
            >
              {tab.label}<span className={`ml-1.5 rounded-md px-1.5 py-0.5 text-[10px] tabular-nums ${filter === tab.id ? 'bg-white/15 text-white' : 'bg-[#f2eee6] text-slate-500'}`}>{tab.count}</span>
            </button>
          ))}
        </div>
      </section>

      <section aria-label="Liste des missions" className="overflow-hidden rounded-2xl border border-[#e6dfd3] bg-[#fffdf9] shadow-[0_8px_28px_rgba(48,46,36,0.04)]">
        {tableContent}
      </section>
    </div>
  );
}
