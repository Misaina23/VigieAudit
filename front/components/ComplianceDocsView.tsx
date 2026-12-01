import { Ban, CheckSquare, Lock, Scale, ShieldCheck } from 'lucide-react';

export function ComplianceDocsView() {
  return (
    <div className="max-w-4xl space-y-8">
      <div>
        <h1 className="font-display text-2xl font-semibold tracking-tight text-white">
          Architecture, sécurité et conformité légale
        </h1>
        <p className="mt-1.5 text-sm text-slate-400 max-w-2xl">
          Principes directeurs d’exploitation de l’assistant d’audit : orchestration défensive encadrée, séparation des rôles et validation juridique préalable.
        </p>
      </div>

      {/* Architectural Guarantees */}
      <div className="bg-[#0e1420] border border-slate-800 rounded-lg p-6 space-y-5">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-blue-400" />
          <h2 className="text-base font-semibold text-white">
            Garanties techniques d’architecture
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm text-slate-300">
          <div className="space-y-1.5">
            <div className="font-medium text-white">Orchestrateur sans commande arbitraire</div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Le backend n’accepte jamais de ligne de commande saisie par l’utilisateur : seuls des profils prédéfinis et validés côté serveur sont exécutés dans des sandboxes isolées détruites après usage.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="font-medium text-white">Protection SSRF et blocage hors portée</div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Toute URL cible est résolue puis confrontée à la portée déclarée, aux exclusions et aux plages privées/locales avant toute requête réseau ou orchestration.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="font-medium text-white">Chiffrement des preuves au repos</div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Les lettres de mission, emails de consentement et attestations sont chiffrés via AES-256-GCM côté serveur ; seule leur empreinte SHA-256 apparaît dans les vues de suivi.
            </p>
          </div>
          <div className="space-y-1.5">
            <div className="font-medium text-white">Journal d’audit immuable (append-only)</div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Chaque autorisation, scan confirmé, arrêt d’urgence ou export est chaîné cryptographiquement par empreinte SHA-256 vérifiable à tout moment.
            </p>
          </div>
        </div>
      </div>

      {/* Prohibitions (Section 6) */}
      <div className="bg-[#0e1420] border border-slate-800 rounded-lg p-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <Ban className="w-5 h-5 text-red-400" />
          <h2 className="text-base font-semibold text-white">
            Limites strictes de l’agent
          </h2>
        </div>

        <ul className="space-y-2.5 text-sm text-slate-300">
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>Avec une autorisation validée, l’IA peut proposer des vérifications non destructives avec des comptes et données de test dans la portée approuvée. Elle ne génère aucun code d’exploitation ni payload opérationnel d’injection SQL, XSS ou commande.</span>
          </li>
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>Ne jamais lancer de scan actif sans autorisation vérifiée et confirmation explicite horodatée (« CONFIRMER »).</span>
          </li>
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>Ne jamais permettre de cibler un domaine ou chemin situé hors de la portée déclarée ou dans les exclusions.</span>
          </li>
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>Les dates de validité sont obligatoires et contrôlées côté serveur à chaque action d’audit ; une autorisation future ou expirée ne donne aucun accès aux fonctions d’analyse.</span>
          </li>
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>Ne jamais stocker d’identifiants ni de preuves d’autorisation en clair.</span>
          </li>
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>Une autorisation ne permet pas un contournement actif d’authentification ni un scan intrusif en production, le maintien d’un accès clandestin ou l’évasion de détection.</span>
          </li>
          <li className="flex items-start gap-2.5">
            <Lock className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <span>L’exécution active reste désactivée tant qu’un moteur isolé n’est pas configuré ; seules les vérifications passives et l’import de rapports sont disponibles.</span>
          </li>
        </ul>
      </div>

      {/* Legal Notice (Section 8) */}
      <div className="bg-amber-950/30 border border-amber-500/40 rounded-lg p-6 space-y-3">
        <div className="flex items-center gap-2.5">
          <Scale className="w-5 h-5 text-amber-400" />
          <h2 className="text-base font-semibold text-amber-200">
            Validation juridique préalable avant mise en production
          </h2>
        </div>
        <p className="text-sm text-amber-100/80 leading-relaxed">
          Avant tout déploiement réel de cet outil, le processus d’autorisation, les clauses de limitation de responsabilité et les formulaires de consentement doivent être relus et validés par un juriste afin d’assurer leur pleine conformité avec la législation malgache applicable à la cybersécurité et à la protection des données personnelles.
        </p>
        <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-amber-200/90">
          <div className="inline-flex items-center gap-2">
            <CheckSquare className="w-4 h-4 text-amber-400 shrink-0" />
            <span>Mandat écrit et signé du propriétaire de la cible</span>
          </div>
          <div className="inline-flex items-center gap-2">
            <CheckSquare className="w-4 h-4 text-amber-400 shrink-0" />
            <span>Archivage chiffré et durée de rétention encadrée</span>
          </div>
        </div>
      </div>
    </div>
  );
}
