import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { KeyRound, UserPlus } from 'lucide-react';
import type { ManagedUserSummary, UserRole } from '@shared/types/audit';
import { apiFetch } from '../lib/api';

interface UsersManagementViewProps {
  token: string;
  currentUserId: string;
}

const ROLE_LABELS: Record<UserRole, string> = {
  admin: 'Administrateur',
  consultant: 'Consultant',
  client_readonly: 'Client · Lecture seule',
};

export function UsersManagementView({ token, currentUserId }: UsersManagementViewProps) {
  const [users, setUsers] = useState<ManagedUserSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [role, setRole] = useState<UserRole>('consultant');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [resetTarget, setResetTarget] = useState<ManagedUserSummary | null>(null);
  const [resetPasswordValue, setResetPasswordValue] = useState('');

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const response = await apiFetch('/api/users', {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await response.json()) as { users?: ManagedUserSummary[]; error?: string };
      if (!response.ok) {
        setErrorMsg(data.error || 'Impossible de charger les comptes utilisateurs.');
      } else {
        setUsers(data.users ?? []);
      }
    } catch {
      setErrorMsg('Erreur réseau lors du chargement des utilisateurs.');
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void fetchUsers();
  }, [fetchUsers]);

  const handleCreateUser = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    setSubmitting(true);
    try {
      const response = await apiFetch('/api/users', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ name, email, organization, role, password }),
      });
      const data = (await response.json()) as { user?: ManagedUserSummary; error?: string };
      if (!response.ok || !data.user) {
        setErrorMsg(data.error || 'Impossible de créer le compte.');
        return;
      }
      setUsers((prev) => [data.user!, ...prev]);
      setName('');
      setEmail('');
      setOrganization('');
      setPassword('');
      setSuccessMsg(`Compte créé pour ${data.user.name} (${ROLE_LABELS[data.user.role]}).`);
    } catch {
      setErrorMsg('Erreur réseau lors de la création du compte.');
    } finally {
      setSubmitting(false);
    }
  };

  const patchUser = async (
    targetId: string,
    payload: { role?: UserRole; active?: boolean; newPassword?: string },
    successLabel: string,
  ) => {
    setUpdatingId(targetId);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const response = await apiFetch(`/api/users/${targetId}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });
      const data = (await response.json()) as { user?: ManagedUserSummary; error?: string };
      if (!response.ok || !data.user) {
        setErrorMsg(data.error || 'Impossible de mettre à jour le compte.');
        return;
      }
      setUsers((prev) => prev.map((u) => (u.id === targetId ? data.user! : u)));
      setSuccessMsg(successLabel);
      setResetTarget(null);
      setResetPasswordValue('');
    } catch {
      setErrorMsg('Erreur réseau lors de la mise à jour du compte.');
    } finally {
      setUpdatingId(null);
    }
  };

  const formatDate = (iso: string) => {
    try {
      return new Intl.DateTimeFormat('fr-FR', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
      }).format(new Date(iso));
    } catch {
      return iso;
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-semibold tracking-tight text-white">
          Utilisateurs et contrôle d’accès
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Provisionnez, suspendez ou mettez à jour les rôles des consultants et clients. Les mots de passe sont hachés côté serveur (scrypt) et chaque opération est journalisée.
        </p>
      </div>

      {errorMsg && (
        <div role="alert" className="rounded-md border border-red-500/40 bg-red-950/50 px-4 py-3 text-xs font-medium text-red-200">
          {errorMsg}
        </div>
      )}

      {successMsg && (
        <div className="rounded-md border border-emerald-500/40 bg-emerald-950/50 px-4 py-3 text-xs font-medium text-emerald-200">
          {successMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        {/* Create account form */}
        <form
          onSubmit={(e) => void handleCreateUser(e)}
          className="bg-[#0e1420] border border-slate-800 rounded-lg p-5 space-y-4"
        >
          <h2 className="font-display text-sm font-semibold text-white">
            Ajouter un utilisateur
          </h2>

          <div>
            <label htmlFor="user-name" className="block text-xs font-medium text-slate-300 mb-1">
              Nom complet *
            </label>
            <input
              id="user-name"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Ex. Jean Randria"
              className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>

          <div>
            <label htmlFor="user-email" className="block text-xs font-medium text-slate-300 mb-1">
              Adresse e-mail *
            </label>
            <input
              id="user-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="jean@organisation.mg"
              className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>

          <div>
            <label htmlFor="user-org" className="block text-xs font-medium text-slate-300 mb-1">
              Organisation *
            </label>
            <input
              id="user-org"
              required
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              placeholder="Nom du cabinet ou client"
              className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>

          <div>
            <label htmlFor="user-role" className="block text-xs font-medium text-slate-300 mb-1">
              Rôle *
            </label>
            <select
              id="user-role"
              value={role}
              onChange={(e) => setRole(e.target.value as UserRole)}
              className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            >
              <option value="consultant">Consultant (création & analyse)</option>
              <option value="client_readonly">Client (lecture seule)</option>
              <option value="admin">Administrateur (validation & audit)</option>
            </select>
          </div>

          <div>
            <label htmlFor="user-password" className="block text-xs font-medium text-slate-300 mb-1">
              Mot de passe initial *
            </label>
            <input
              id="user-password"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="8 caractères minimum"
              className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <UserPlus className="h-3.5 w-3.5" />
            <span>{submitting ? 'Création…' : 'Créer le compte'}</span>
          </button>
        </form>

        {/* Accounts list */}
        <div className="lg:col-span-2 bg-[#0e1420] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-white">
              Comptes enregistrés
            </h2>
            <span className="font-mono text-xs tabular-nums text-slate-400">
              {users.length} compte(s)
            </span>
          </div>

          {loading ? (
            <div className="divide-y divide-slate-800">
              {[1, 2, 3].map((row) => (
                <div key={row} className="px-5 py-4 flex items-center justify-between gap-4 animate-pulse">
                  <div className="h-4 w-1/3 rounded bg-slate-800" />
                  <div className="h-4 w-1/4 rounded bg-slate-800" />
                </div>
              ))}
            </div>
          ) : users.length === 0 ? (
            <div className="px-6 py-10 text-center text-xs text-slate-400">
              Aucun utilisateur stocké dans le registre. Créez ici vos comptes consultants et clients.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0b101b] text-xs font-medium text-slate-400">
                    <th className="px-4 py-2.5">Utilisateur</th>
                    <th className="px-4 py-2.5">Rôle</th>
                    <th className="px-4 py-2.5">Statut</th>
                    <th className="px-4 py-2.5 whitespace-nowrap">Création</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {users.map((u) => {
                    const isSelf = u.id === currentUserId;
                    const busy = updatingId === u.id;
                    return (
                      <tr key={u.id} className="hover:bg-[#131c2e]/70">
                        <td className="px-4 py-3">
                          <div className="font-medium text-white">
                            {u.name} {isSelf && <span className="text-slate-400">(vous)</span>}
                          </div>
                          <div className="font-mono text-slate-400">{u.email}</div>
                          <div className="text-[11px] text-slate-500">{u.organization}</div>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <select
                            aria-label={`Rôle de ${u.name}`}
                            disabled={busy || isSelf}
                            value={u.role}
                            onChange={(e) =>
                              void patchUser(
                                u.id,
                                { role: e.target.value as UserRole },
                                `Rôle mis à jour pour ${u.name}.`,
                              )
                            }
                            className="rounded border border-slate-700/80 bg-[#090e18] px-2 py-1 text-xs text-slate-200 disabled:opacity-60"
                          >
                            <option value="admin">Administrateur</option>
                            <option value="consultant">Consultant</option>
                            <option value="client_readonly">Client · Lecture seule</option>
                          </select>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <span
                            className={`font-medium ${
                              u.active ? 'text-emerald-400' : 'text-red-400'
                            }`}
                          >
                            {u.active ? 'Actif' : 'Suspendu'}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                          {formatDate(u.createdAt)}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap space-x-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              setResetTarget(u);
                              setResetPasswordValue('');
                            }}
                            className="inline-flex items-center gap-1 rounded border border-slate-700/80 bg-[#090e18] px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
                          >
                            <KeyRound className="h-3 w-3" />
                            <span>Mot de passe</span>
                          </button>
                          <button
                            type="button"
                            disabled={busy || isSelf}
                            onClick={() =>
                              void patchUser(
                                u.id,
                                { active: !u.active },
                                u.active
                                  ? `Compte de ${u.name} suspendu.`
                                  : `Compte de ${u.name} réactivé.`,
                              )
                            }
                            className={`rounded border px-2 py-1 text-[11px] font-medium cursor-pointer disabled:opacity-50 ${
                              u.active
                                ? 'border-red-500/40 bg-red-950/50 text-red-200 hover:bg-red-900/60'
                                : 'border-emerald-500/40 bg-emerald-950/50 text-emerald-200 hover:bg-emerald-900/60'
                            }`}
                          >
                            {u.active ? 'Suspendre' : 'Réactiver'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Password reset modal */}
      {resetTarget && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-pw-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void patchUser(
                resetTarget.id,
                { newPassword: resetPasswordValue },
                `Mot de passe réinitialisé pour ${resetTarget.name}.`,
              );
            }}
            className="w-full max-w-md rounded-lg border border-slate-800 bg-[#0e1420] p-6 space-y-4 shadow-2xl"
          >
            <h3 id="reset-pw-title" className="text-base font-semibold text-white">
              Réinitialiser le mot de passe
            </h3>
            <p className="text-xs text-slate-400">
              Définissez un nouveau mot de passe temporaire pour <span className="font-medium text-white">{resetTarget.name}</span> ({resetTarget.email}).
            </p>
            <div>
              <label htmlFor="reset-pw-input" className="block text-xs font-medium text-slate-300 mb-1">
                Nouveau mot de passe *
              </label>
              <input
                id="reset-pw-input"
                type="password"
                required
                minLength={8}
                value={resetPasswordValue}
                onChange={(e) => setResetPasswordValue(e.target.value)}
                placeholder="8 caractères minimum"
                className="w-full rounded-md border border-slate-700/80 bg-[#090e18] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="rounded-md border border-slate-700 bg-[#090e18] px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-white cursor-pointer"
              >
                Annuler
              </button>
              <button
                type="submit"
                disabled={updatingId === resetTarget.id || resetPasswordValue.length < 8}
                className="rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50 cursor-pointer"
              >
                Enregistrer
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
