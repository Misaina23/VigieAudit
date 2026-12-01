import { useCallback, useEffect, useState } from 'react';
import {
  FileCheck2,
  FolderKanban,
  KeyRound,
  LogOut,
  Menu,
  Plus,
  RotateCcw,
  Scale,
  ScrollText,
  Users,
  X,
} from 'lucide-react';
import type { AuditMission, AuthStatusResponse, UserSession } from '@shared/types/audit';
import { apiFetch } from './lib/api';
import { LoginView } from './components/LoginView';
import { MissionsDashboard } from './components/MissionsDashboard';
import { MissionCreationView } from './components/MissionCreationView';
import { MissionWorkspace } from './components/MissionWorkspace';
import { AuditLogView } from './components/AuditLogView';
import { ComplianceDocsView } from './components/ComplianceDocsView';
import { UsersManagementView } from './components/UsersManagementView';
import { DevMiainaSignature, IntroSplash, VigieAuditLogo } from './components/BrandMarks';

type AppRoute = 'missions' | 'new_mission' | 'workspace' | 'audit_logs' | 'users' | 'compliance';

const ROLE_LABELS: Record<UserSession['user']['role'], string> = {
  admin: 'Administrateur',
  consultant: 'Consultant',
  client_readonly: 'Client · Lecture seule',
};

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [session, setSession] = useState<UserSession | null>(null);
  const [missions, setMissions] = useState<AuditMission[]>([]);
  const [loadingMissions, setLoadingMissions] = useState(false);

  const [route, setRoute] = useState<AppRoute>('missions');
  const [selectedMissionId, setSelectedMissionId] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [replaySplashCount, setReplaySplashCount] = useState(0);

  const [passwordModalOpen, setPasswordModalOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [passwordSaving, setPasswordSaving] = useState(false);
  const [passwordMsg, setPasswordMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadAuthStatus = useCallback(async () => {
    setAuthError(null);
    try {
      const res = await apiFetch('/api/auth/status');
      if (!res.ok) {
        const error = (await res.json()) as { error?: string };
        throw new Error(error.error || 'Authentification indisponible.');
      }
      const data = (await res.json()) as AuthStatusResponse;
      setAuthStatus(data);
    } catch (error) {
      setAuthError(error instanceof Error ? error.message : 'Serveur indisponible.');
    }
  }, []);

  const fetchMissions = useCallback(async (token: string) => {
    setLoadingMissions(true);
    try {
      const res = await apiFetch('/api/missions', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        if (res.status === 401) {
          setSession(null);
          return;
        }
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
    void loadAuthStatus();
  }, [loadAuthStatus]);

  const handleAuthenticated = async (newSession: UserSession) => {
    setSession(newSession);
    setAuthStatus({ requiresSetup: false, hasEnvAdminPasscode: authStatus?.hasEnvAdminPasscode ?? false });
    setRoute('missions');
    setSelectedMissionId(null);
    await fetchMissions(newSession.token);
  };

  const handleLogout = async () => {
    const activeToken = session?.token;
    setSession(null);
    setMissions([]);
    setSelectedMissionId(null);
    setRoute('missions');
    setMobileMenuOpen(false);

    if (activeToken) {
      try {
        await apiFetch('/api/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${activeToken}` },
        });
      } catch {
        // Session already cleared from client memory
      }
    }
    await loadAuthStatus();
  };

  const handleChangeOwnPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session) return;
    setPasswordSaving(true);
    setPasswordMsg(null);
    try {
      const res = await apiFetch('/api/auth/change-password', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setPasswordMsg({ type: 'err', text: data.error || 'Impossible de modifier le mot de passe.' });
      } else {
        setPasswordMsg({ type: 'ok', text: 'Mot de passe mis à jour avec succès.' });
        setCurrentPassword('');
        setNewPassword('');
      }
    } catch {
      setPasswordMsg({ type: 'err', text: 'Erreur réseau lors du changement de mot de passe.' });
    } finally {
      setPasswordSaving(false);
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

  if (!session) {
    if (!authStatus) {
      return (
        <>
          <IntroSplash key={replaySplashCount} forceShow={replaySplashCount > 0} />
          <div className="min-h-screen flex items-center justify-center bg-[#080b12] px-6">
            {authError ? (
              <div role="alert" className="max-w-md rounded-lg border border-red-500/40 bg-[#0e1420] p-6 text-center space-y-3">
                <div className="text-sm font-medium text-red-300">{authError}</div>
                <button
                  type="button"
                  onClick={() => void loadAuthStatus()}
                  className="inline-flex items-center justify-center rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 cursor-pointer"
                >
                  Réessayer
                </button>
              </div>
            ) : (
              <div className="text-sm text-slate-400">Vérification de la session…</div>
            )}
          </div>
        </>
      );
    }

    return (
      <>
        <IntroSplash key={replaySplashCount} forceShow={replaySplashCount > 0} />
        <LoginView
          requiresSetup={authStatus.requiresSetup}
          onAuthenticated={(sess) => void handleAuthenticated(sess)}
          onReplayIntro={() => setReplaySplashCount((c) => c + 1)}
        />
      </>
    );
  }

  const selectedMission = missions.find((m) => m.id === selectedMissionId) ?? null;

  const breadcrumbText = (() => {
    if (route === 'missions') return 'Missions';
    if (route === 'new_mission') return 'Missions / Nouvelle mission';
    if (route === 'workspace' && selectedMission) {
      return `Missions / ${selectedMission.refMission}`;
    }
    if (route === 'audit_logs') return 'Journal d’audit';
    if (route === 'users') return 'Utilisateurs & Accès';
    return 'Conformité & Cadre légal';
  })();

  const navigate = (next: AppRoute) => {
    setRoute(next);
    setMobileMenuOpen(false);
  };

  const navItems: Array<{
    id: AppRoute;
    label: string;
    icon: typeof FolderKanban;
    hideForClient?: boolean;
    adminOnly?: boolean;
  }> = [
    { id: 'missions', label: 'Missions', icon: FolderKanban },
    { id: 'new_mission', label: 'Nouvelle mission', icon: FileCheck2, hideForClient: true },
    { id: 'audit_logs', label: 'Journal d’audit', icon: ScrollText, adminOnly: true },
    { id: 'users', label: 'Utilisateurs & Accès', icon: Users, adminOnly: true },
    { id: 'compliance', label: 'Conformité & Docs', icon: Scale },
  ];

  return (
    <div className="min-h-screen flex bg-[#080b12] text-slate-100">
      <IntroSplash key={replaySplashCount} forceShow={replaySplashCount > 0} />

      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-xs lg:hidden"
        />
      )}

      {/* Application Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex h-dvh w-[248px] flex-col justify-between overflow-y-auto border-r border-slate-800/90 bg-[#0b101b] text-slate-300 transition-transform duration-200 lg:fixed lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div>
          <div className="flex h-14 items-center justify-between border-b border-slate-800/90 px-5">
            <button
              type="button"
              onClick={() => navigate('missions')}
              className="flex items-center gap-2.5 text-left cursor-pointer whitespace-nowrap"
            >
              <VigieAuditLogo size={30} className="shrink-0" />
              <span className="font-display text-[15px] font-semibold tracking-tight text-white">
                VigieAudit
              </span>
            </button>
            <button
              type="button"
              aria-label="Fermer le menu"
              onClick={() => setMobileMenuOpen(false)}
              className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-white lg:hidden cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <nav aria-label="Navigation principale" className="space-y-1 px-3 py-4">
            {navItems
              .filter((item) => {
                if (item.hideForClient && session.user.role === 'client_readonly') return false;
                if (item.adminOnly && session.user.role !== 'admin') return false;
                return true;
              })
              .map((item) => {
                const Icon = item.icon;
                const active =
                  route === item.id || (route === 'workspace' && item.id === 'missions');
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-[13px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-[#131c2e] text-white border border-slate-700/80'
                        : 'text-slate-400 border border-transparent hover:bg-[#111827] hover:text-slate-100'
                    }`}
                  >
                    <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
          </nav>
        </div>

        {/* Signed-in account, sign out & DevMiaina attribution */}
        <div className="border-t border-slate-800/90 p-4 space-y-3">
          <div className="min-w-0">
            <div className="truncate text-xs font-medium text-white">{session.user.name}</div>
            <div className="mt-0.5 truncate text-[11px] text-slate-400">
              {ROLE_LABELS[session.user.role]} · {session.user.organization}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => {
                setPasswordMsg(null);
                setCurrentPassword('');
                setNewPassword('');
                setPasswordModalOpen(true);
              }}
              className="flex items-center justify-center gap-1.5 rounded-md border border-slate-800 bg-[#0e1524] px-2.5 py-2 text-[11px] font-medium text-slate-200 transition-colors hover:border-slate-700 hover:bg-slate-800 hover:text-white cursor-pointer whitespace-nowrap"
            >
              <KeyRound className="h-3 w-3 shrink-0" />
              <span>Mot de passe</span>
            </button>
            <button
              type="button"
              onClick={() => void handleLogout()}
              className="flex items-center justify-center gap-1.5 rounded-md border border-slate-800 bg-[#0e1524] px-2.5 py-2 text-[11px] font-medium text-slate-200 transition-colors hover:border-slate-700 hover:bg-slate-800 hover:text-white cursor-pointer whitespace-nowrap"
            >
              <LogOut className="h-3 w-3 shrink-0" />
              <span>Déconnexion</span>
            </button>
          </div>
          <div className="pt-2.5 border-t border-slate-800/70 flex items-center justify-between gap-2">
            <DevMiainaSignature compact />
            <button
              type="button"
              title="Rejouer l'animation du logo VA"
              onClick={() => setReplaySplashCount((c) => c + 1)}
              className="rounded border border-slate-800 bg-[#0e1524] p-1.5 text-slate-400 hover:text-blue-400 hover:border-slate-700 transition-colors cursor-pointer"
            >
              <RotateCcw className="h-3 w-3" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col lg:ml-[248px]">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary CTA on right */}
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-8 border-b border-slate-800/90 bg-[#0b101b]/95 backdrop-blur-xs px-4 sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Ouvrir le menu"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-white lg:hidden cursor-pointer"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="truncate text-sm font-medium text-slate-300">
              <span className="text-slate-500">VigieAudit / </span>
              <span className="text-slate-100">{breadcrumbText}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {session.user.role !== 'client_readonly' && route !== 'new_mission' && (
              <button
                type="button"
                onClick={() => navigate('new_mission')}
                className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Nouvelle mission</span>
              </button>
            )}
          </div>
        </header>

        {/* Viewport */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6 lg:p-8">
          {route === 'missions' ? (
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
          ) : route === 'audit_logs' && session.user.role === 'admin' ? (
            <AuditLogView token={session.token} />
          ) : route === 'users' && session.user.role === 'admin' ? (
            <UsersManagementView token={session.token} currentUserId={session.user.id} />
          ) : (
            <ComplianceDocsView />
          )}
        </main>
      </div>

      {passwordModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="own-pw-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <form
            onSubmit={(e) => void handleChangeOwnPassword(e)}
            className="w-full max-w-md rounded-lg border border-slate-800 bg-[#0e1420] p-6 space-y-4 shadow-2xl"
          >
            <h3 id="own-pw-title" className="text-base font-semibold text-white">
              Changer mon mot de passe
            </h3>
            {passwordMsg && (
              <div
                className={`rounded-md border px-3 py-2 text-xs font-medium ${
                  passwordMsg.type === 'ok'
                    ? 'border-emerald-500/40 bg-emerald-950/50 text-emerald-200'
                    : 'border-red-500/40 bg-red-950/50 text-red-200'
                }`}
              >
                {passwordMsg.text}
              </div>
            )}
            <div>
              <label htmlFor="own-current-pw" className="block text-xs font-medium text-slate-300 mb-1">
                Mot de passe actuel *
              </label>
              <input
                id="own-current-pw"
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="own-new-pw" className="block text-xs font-medium text-slate-300 mb-1">
                Nouveau mot de passe *
              </label>
              <input
                id="own-new-pw"
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="8 caractères minimum"
                className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPasswordModalOpen(false)}
                className="rounded-md border border-slate-700 bg-[#090e18] px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-white cursor-pointer"
              >
                Fermer
              </button>
              <button
                type="submit"
                disabled={passwordSaving}
                className="rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50 cursor-pointer"
              >
                {passwordSaving ? 'Mise à jour…' : 'Mettre à jour'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
