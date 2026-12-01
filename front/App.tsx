import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FileCheck2,
  FolderKanban,
  Menu,
  Plus,
  Scale,
  Shield,
  ScrollText,
  X,
} from 'lucide-react';
import type { AuditMission, UserProfile, UserSession } from '@shared/types/audit';
import { apiFetch } from './lib/api';
import { MissionsDashboard } from './components/MissionsDashboard';
import { MissionCreationView } from './components/MissionCreationView';
import { MissionWorkspace } from './components/MissionWorkspace';
import { AuditLogView } from './components/AuditLogView';
import { ComplianceDocsView } from './components/ComplianceDocsView';

type AppRoute = 'missions' | 'new_mission' | 'workspace' | 'audit_logs' | 'compliance';

export default function App() {
  const [profiles, setProfiles] = useState<UserProfile[]>([]);
  const [session, setSession] = useState<UserSession | null>(null);
  const [missions, setMissions] = useState<AuditMission[]>([]);
  const [loadingMissions, setLoadingMissions] = useState(true);
  const [sessionError, setSessionError] = useState<string | null>(null);

  const [route, setRoute] = useState<AppRoute>('missions');
  const [selectedMissionId, setSelectedMissionId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const openSessionForProfile = useCallback(async (userId?: string) => {
    const res = await apiFetch('/api/auth/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    if (!res.ok) {
      const error = (await res.json()) as { error?: string };
      throw new Error(error.error || 'Impossible d’ouvrir une session.');
    }
    const data = (await res.json()) as UserSession;
    setSession(data);
    return data;
  }, []);

  const fetchMissions = useCallback(async (token: string) => {
    setLoadingMissions(true);
    try {
      const res = await apiFetch('/api/missions', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        const error = (await res.json()) as { error?: string };
        throw new Error(error.error || 'Impossible de charger les missions.');
      }
      const data = (await res.json()) as { missions?: AuditMission[] };
      setMissions(data.missions ?? []);
    } finally {
      setLoadingMissions(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const pRes = await apiFetch('/api/auth/profiles');
        if (!pRes.ok) {
          const error = (await pRes.json()) as { error?: string };
          throw new Error(error.error || 'Authentification indisponible.');
        }
        const pData = (await pRes.json()) as { profiles?: UserProfile[] };
        if (active && pData.profiles) {
          setProfiles(pData.profiles);
        }
        const sess = await openSessionForProfile(pData.profiles?.[0]?.id);
        if (active && sess?.token) {
          await fetchMissions(sess.token);
        }
      } catch (error) {
        if (active) {
          setLoadingMissions(false);
          setSessionError(error instanceof Error ? error.message : 'Session indisponible.');
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [openSessionForProfile, fetchMissions]);

  const handleSwitchProfile = async (userId: string) => {
    const sess = await openSessionForProfile(userId);
    if (sess?.token) {
      await fetchMissions(sess.token);
      if (sess.user.role === 'client_readonly' && route === 'new_mission') {
        setRoute('missions');
      }
    }
  };

  const handleMissionCreated = (mission: AuditMission) => {
    setMissions((prev) => [mission, ...prev]);
    setSelectedMissionId(mission.id);
    setRoute('workspace');
  };

  const handleMissionUpdated = useCallback((updated: AuditMission) => {
    setMissions((prev) => {
      const exists = prev.some((m) => m.id === updated.id);
      return exists ? prev.map((m) => (m.id === updated.id ? updated : m)) : [updated, ...prev];
    });
  }, []);

  const selectedMission = missions.find((m) => m.id === selectedMissionId) ?? null;

  const breadcrumbText = (() => {
    if (route === 'missions') return 'Missions';
    if (route === 'new_mission') return 'Missions / Nouvelle mission';
    if (route === 'workspace' && selectedMission) {
      return `Missions / ${selectedMission.refMission}`;
    }
    if (route === 'audit_logs') return 'Journal d’audit';
    return 'Conformité & Cadre légal';
  })();

  const navigate = (next: AppRoute) => {
    setRoute(next);
    setMobileMenuOpen(false);
  };

  const navItems: Array<{ id: AppRoute; label: string; icon: typeof FolderKanban; hideForClient?: boolean }> = [
    { id: 'missions', label: 'Missions', icon: FolderKanban },
    { id: 'new_mission', label: 'Nouvelle mission', icon: FileCheck2, hideForClient: true },
    { id: 'audit_logs', label: 'Journal d’audit', icon: ScrollText },
    { id: 'compliance', label: 'Conformité & Docs', icon: Scale },
  ];

  return (
    <div className="min-h-screen flex bg-[#f5f1e8] text-[#252921]">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-40 bg-slate-950/55 backdrop-blur-sm lg:hidden"
        />
      )}

      {/* Application navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex h-dvh w-[272px] flex-col justify-between overflow-y-auto border-r border-white/10 bg-[#202a23] text-slate-300 shadow-2xl shadow-slate-950/10 transition-transform duration-200 lg:fixed lg:translate-x-0 lg:shadow-none ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div>
          <div className="flex h-[76px] items-center justify-between border-b border-white/10 px-6">
            <button type="button" onClick={() => navigate('missions')} className="group flex items-center gap-3 text-left">
              <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#d18a61] text-[#241e19] shadow-lg shadow-black/20 transition-transform group-hover:scale-105">
                <Shield className="h-5 w-5" strokeWidth={2.5} />
              </span>
              <span>
                <span className="block font-display text-[17px] font-bold tracking-tight text-white">VigieAudit</span>
                <span className="mt-0.5 block text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-400">Security workspace</span>
              </span>
            </button>
            <button
              type="button"
              aria-label="Fermer le menu"
              onClick={() => setMobileMenuOpen(false)}
              className="rounded-lg p-2 text-slate-400 transition-colors hover:bg-white/10 hover:text-white lg:hidden"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="px-6 pb-2 pt-8 text-[10px] font-bold uppercase tracking-[0.2em] text-slate-500">
            Espace de travail
          </div>
          <nav aria-label="Navigation principale" className="space-y-1.5 px-3">
            {navItems
              .filter((item) => !(item.hideForClient && session?.user.role === 'client_readonly'))
              .map((item) => {
                const Icon = item.icon;
                const active =
                  route === item.id || (route === 'workspace' && item.id === 'missions');
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`group relative flex w-full items-center gap-3 rounded-xl px-3.5 py-3 text-[13px] font-semibold transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-[#d18a61]/15 text-[#f1c7a6] shadow-inner shadow-white/5 before:absolute before:inset-y-2.5 before:left-0 before:w-0.5 before:rounded-full before:bg-[#d18a61]'
                        : 'text-slate-400 hover:bg-white/[0.06] hover:text-white'
                    }`}
                  >
                    <Icon className={`h-[18px] w-[18px] shrink-0 ${active ? 'text-[#e6a77f]' : 'text-slate-500 group-hover:text-slate-300'}`} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
          </nav>
          <div className="mx-5 mt-8 rounded-2xl border border-white/10 bg-gradient-to-br from-white/[0.07] to-white/[0.02] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
              <Activity className="h-4 w-4 text-[#a9b88c]" />
              Audit encadré
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
              Les vérifications restent limitées aux autorisations et portées déclarées.
            </p>
          </div>
        </div>

        {/* Demo role switcher; production authentication is not configured. */}
        <div className="space-y-3 border-t border-white/10 p-4">
          <label htmlFor="roleSwitcher" className="block text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500">
            Profil de démonstration (développement)
          </label>
          <select
            id="roleSwitcher"
            value={session?.user.id ?? ''}
            onChange={(e) => void handleSwitchProfile(e.target.value)}
            className="w-full rounded-xl border border-white/10 bg-white/[0.06] px-3 py-2.5 text-xs font-medium text-slate-100 outline-none transition-colors focus:border-[#d18a61] focus:ring-2 focus:ring-[#d18a61]/20"
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.role === 'admin' ? 'Admin' : p.role === 'consultant' ? 'Consultant' : 'Client · Lecture seule'})
              </option>
            ))}
          </select>
          {session && (
            <div className="truncate px-1 text-[11px] text-slate-500">{session.user.organization}</div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col lg:ml-[272px]">
        {/* Top Bar Contract: Breadcrumb on left, max 1 primary CTA on right */}
        <header className="sticky top-0 z-30 flex h-[68px] items-center justify-between gap-4 border-b border-[#e6dfd3] bg-[#fbfaf7]/95 px-4 shadow-[0_1px_3px_rgba(37,41,33,0.04)] backdrop-blur-xl sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Ouvrir le menu"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg p-2 text-slate-600 transition-colors hover:bg-[#eee8dc] hover:text-slate-900 lg:hidden"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              <div className="truncate text-[11px] font-medium text-slate-400">VigieAudit <span className="px-1 text-slate-300">/</span> Workspace</div>
              <div className="truncate text-sm font-semibold text-slate-700">{breadcrumbText}</div>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {session?.user.role !== 'client_readonly' && route !== 'new_mission' && (
              <button
                type="button"
                onClick={() => navigate('new_mission')}
                className="inline-flex shrink-0 cursor-pointer items-center gap-2 rounded-xl bg-[#343c31] px-4 py-2.5 text-xs font-semibold text-[#fffdf8] shadow-lg shadow-[#343c31]/10 transition-all hover:-translate-y-0.5 hover:bg-[#252d24] hover:shadow-[#343c31]/15"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Nouvelle mission</span>
              </button>
            )}
          </div>
        </header>

        {/* Viewport */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-7 lg:p-9">
          {!session ? (
            <div
              role={sessionError ? 'alert' : undefined}
              className={`py-16 text-center text-sm ${sessionError ? 'text-red-700' : 'text-slate-500'}`}
            >
              {sessionError || 'Initialisation de l’authentification…'}
            </div>
          ) : route === 'missions' ? (
            <MissionsDashboard
              missions={missions}
              loading={loadingMissions}
              userRole={session.user.role}
              onSelectMission={(id) => {
                setSelectedMissionId(id);
                setRoute('workspace');
              }}
              onCreateNew={() => navigate('new_mission')}
            />
          ) : route === 'new_mission' ? (
            <MissionCreationView
              token={session.token}
              defaultConsultantName={session.user.name}
              onCancel={() => navigate('missions')}
              onCreated={handleMissionCreated}
            />
          ) : route === 'workspace' && selectedMission ? (
            <MissionWorkspace
              mission={selectedMission}
              token={session.token}
              userRole={session.user.role}
              onBack={() => navigate('missions')}
              onMissionUpdated={handleMissionUpdated}
            />
          ) : route === 'audit_logs' ? (
            <AuditLogView token={session.token} />
          ) : (
            <ComplianceDocsView />
          )}
        </main>
      </div>
    </div>
  );
}
