import { useCallback, useEffect, useState } from 'react';
import {
  FileCheck2,
  FolderKanban,
  Menu,
  Plus,
  Scale,
  ScrollText,
  X,
} from 'lucide-react';
import type { AuditMission, UserProfile, UserSession } from '../shared/types/audit';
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
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-40 bg-slate-900/40 lg:hidden"
        />
      )}

      {/* Left Sidebar (256px) */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-white border-r border-slate-200 flex flex-col justify-between transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div>
          {/* Single-line Wordmark */}
          <div className="h-14 px-5 border-b border-slate-200 flex items-center justify-between">
            <button
              type="button"
              onClick={() => navigate('missions')}
              className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
            >
              VigieAudit
            </button>
            <button
              type="button"
              aria-label="Fermer le menu"
              onClick={() => setMobileMenuOpen(false)}
              className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav aria-label="Navigation principale" className="p-3 space-y-1">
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
                    className={`w-full flex items-center gap-2.5 px-3 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
          </nav>
        </div>

        {/* Demo role switcher; production authentication is not configured. */}
        <div className="p-4 border-t border-slate-200 space-y-2">
          <label htmlFor="roleSwitcher" className="block text-xs font-medium text-slate-500">
            Profil de démonstration (développement)
          </label>
          <select
            id="roleSwitcher"
            value={session?.user.id ?? ''}
            onChange={(e) => void handleSwitchProfile(e.target.value)}
            className="w-full px-2.5 py-2 text-xs font-medium bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:border-sky-600"
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.role === 'admin' ? 'Admin' : p.role === 'consultant' ? 'Consultant' : 'Client · Lecture seule'})
              </option>
            ))}
          </select>
          {session && (
            <div className="text-xs text-slate-500 truncate">{session.user.organization}</div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on left, max 1 primary CTA on right */}
        <header className="h-14 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Ouvrir le menu"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 text-slate-600 hover:text-slate-900 cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs font-medium text-slate-500 truncate">
              {breadcrumbText}
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {session?.user.role !== 'client_readonly' && route !== 'new_mission' && (
              <button
                type="button"
                onClick={() => navigate('new_mission')}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Nouvelle mission</span>
              </button>
            )}
          </div>
        </header>

        {/* Viewport */}
        <main className="flex-1 p-4 sm:p-8 max-w-6xl w-full mx-auto">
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
