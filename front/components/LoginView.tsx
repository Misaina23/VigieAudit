import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, Lock, Shield, ShieldCheck } from 'lucide-react';
import type { UserSession } from '@shared/types/audit';
import { apiFetch } from '../lib/api';

interface LoginViewProps {
  requiresSetup: boolean;
  onAuthenticated: (session: UserSession) => void;
}

export function LoginView({ requiresSetup, onAuthenticated }: LoginViewProps) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('VigieAudit');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMsg(null);

    if (requiresSetup) {
      if (password.length < 8) {
        setErrorMsg('Le mot de passe doit contenir au moins 8 caractères.');
        return;
      }
      if (password !== confirmPassword) {
        setErrorMsg('Les deux mots de passe ne correspondent pas.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = requiresSetup ? '/api/auth/setup' : '/api/auth/login';
      const payload = requiresSetup
        ? { name, email, organization, password }
        : { email, password };

      const response = await apiFetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const data = (await response.json()) as Partial<UserSession> & { error?: string };
      if (!response.ok || !data.token || !data.user) {
        setErrorMsg(
          data.error ||
            (requiresSetup
              ? 'Impossible de créer le compte administrateur.'
              : 'E-mail ou mot de passe incorrect.'),
        );
        return;
      }

      onAuthenticated({ token: data.token, user: data.user });
    } catch {
      setErrorMsg('Impossible de joindre le serveur d’authentification.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-white text-slate-900">
      {/* Left governance column */}
      <div className="lg:w-[46%] bg-slate-900 text-slate-100 flex flex-col justify-between px-8 py-10 sm:px-12 sm:py-12 border-b lg:border-b-0 lg:border-r border-slate-800">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded-md bg-blue-600 text-white">
            <Shield className="h-4 w-4" strokeWidth={2.2} />
          </span>
          <span className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap">
            VigieAudit
          </span>
        </div>

        <div className="my-12 lg:my-0 max-w-md space-y-8">
          <div className="space-y-3">
            <h1 className="text-balance font-display text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Orchestration d’audits de sécurité web encadrés
            </h1>
            <p className="text-sm leading-relaxed text-slate-300">
              Chaque mission impose une portée vérifiée côté serveur, une validation manuelle du mandat et une traçabilité cryptographique complète.
            </p>
          </div>

          <dl className="divide-y divide-slate-800 border-t border-b border-slate-800 text-sm">
            <div className="py-3.5">
              <dt className="font-medium text-white">Contrôle strict de périmètre</dt>
              <dd className="mt-1 text-xs leading-relaxed text-slate-400">
                Résolution DNS préalable, blocage des adresses privées et épinglage IP sur chaque vérification.
              </dd>
            </div>
            <div className="py-3.5">
              <dt className="font-medium text-white">Coffre chiffré des autorisations</dt>
              <dd className="mt-1 text-xs leading-relaxed text-slate-400">
                Lettres de mission chiffrées en AES-256-GCM au repos avec contrôle des dates de validité UTC.
              </dd>
            </div>
            <div className="py-3.5">
              <dt className="font-medium text-white">Journal d’audit chaîné SHA-256</dt>
              <dd className="mt-1 text-xs leading-relaxed text-slate-400">
                Toutes les connexions, consultations de preuve, analyses et exports sont horodatés et vérifiables.
              </dd>
            </div>
          </dl>
        </div>

        <p className="text-xs text-slate-400">
          Usage strictement réservé aux audits autorisés par le propriétaire de la cible.
        </p>
      </div>

      {/* Right authentication form */}
      <main className="flex-1 flex items-center justify-center px-6 py-12 sm:px-12 bg-slate-50">
        <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg p-7 sm:p-8">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700">
              {requiresSetup ? (
                <ShieldCheck className="h-4 w-4 shrink-0" />
              ) : (
                <Lock className="h-4 w-4 shrink-0" />
              )}
              <span>{requiresSetup ? 'Première installation' : 'Accès sécurisé'}</span>
            </div>
            <h2 className="font-display text-xl font-semibold tracking-tight text-slate-900">
              {requiresSetup ? 'Initialiser le compte administrateur' : 'Connexion à votre espace'}
            </h2>
            <p className="text-xs leading-relaxed text-slate-600">
              {requiresSetup
                ? 'Aucun administrateur n’est encore enregistré. Créez le premier compte pour sécuriser la plateforme et provisionner votre équipe.'
                : 'Identifiez-vous avec votre compte VigieAudit (administrateur, consultant ou client).'}
            </p>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="mt-5 rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-800"
            >
              {errorMsg}
            </div>
          )}

          <form onSubmit={(e) => void handleSubmit(e)} className="mt-6 space-y-4">
            {requiresSetup && (
              <>
                <div>
                  <label htmlFor="setup-name" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Nom complet
                  </label>
                  <input
                    id="setup-name"
                    type="text"
                    required
                    autoComplete="name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Ex. Marie Rakoto"
                    className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none focus:ring-1 focus:ring-blue-700"
                  />
                </div>

                <div>
                  <label htmlFor="setup-org" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Organisation
                  </label>
                  <input
                    id="setup-org"
                    type="text"
                    required
                    autoComplete="organization"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="Ex. VigieAudit"
                    className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none focus:ring-1 focus:ring-blue-700"
                  />
                </div>
              </>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                Adresse e-mail professionnelle
              </label>
              <input
                id="auth-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="nom@organisation.com"
                className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none focus:ring-1 focus:ring-blue-700"
              />
            </div>

            <div>
              <label htmlFor="auth-password" className="block text-xs font-medium text-slate-700 mb-1.5">
                Mot de passe
              </label>
              <div className="relative">
                <input
                  id="auth-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={requiresSetup ? 8 : 1}
                  autoComplete={requiresSetup ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={requiresSetup ? '8 caractères minimum' : 'Votre mot de passe'}
                  className="w-full rounded-md border border-slate-200 bg-white py-2 pl-3 pr-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none focus:ring-1 focus:ring-blue-700"
                />
                <button
                  type="button"
                  aria-label={showPassword ? 'Masquer le mot de passe' : 'Afficher le mot de passe'}
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-slate-700 cursor-pointer"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {requiresSetup && (
              <div>
                <label htmlFor="auth-password-confirm" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Confirmer le mot de passe
                </label>
                <input
                  id="auth-password-confirm"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={8}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Répétez le mot de passe"
                  className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none focus:ring-1 focus:ring-blue-700"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              aria-busy={submitting}
              className="w-full inline-flex items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              <span>
                {submitting
                  ? 'Vérification…'
                  : requiresSetup
                    ? 'Créer l’administrateur et accéder'
                    : 'Se connecter'}
              </span>
            </button>
          </form>

          <div className="mt-6 border-t border-slate-200 pt-4 text-xs text-slate-500 leading-relaxed">
            {requiresSetup
              ? 'Une fois ce compte créé, l’inscription publique est verrouillée. Vous pourrez ajouter des consultants et des clients depuis l’onglet Utilisateurs.'
              : 'Besoin d’un accès consultant ou client ? Demandez à un administrateur de créer votre compte.'}
          </div>
        </div>
      </main>
    </div>
  );
}
