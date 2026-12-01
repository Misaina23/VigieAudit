import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { AuditFindingSeverity, MissionStatus } from '@shared/types/audit';

export function MissionStatusText({ status }: { status: MissionStatus }) {
  switch (status) {
    case 'en_attente_validation':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-amber-300">
          <Clock className="h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>Autorisation à valider</span>
        </span>
      );
    case 'en_cours':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-blue-300">
          <Clock className="h-3.5 w-3.5 shrink-0 text-blue-400" />
          <span>En cours</span>
        </span>
      );
    case 'planifiee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-emerald-300">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>Planifiée (Autorisée)</span>
        </span>
      );
    case 'terminee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-emerald-300">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>Terminée</span>
        </span>
      );
    case 'bloquee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-red-300">
          <Ban className="h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>Bloquée hors portée</span>
        </span>
      );
    case 'autorisation_refusee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-red-300">
          <Ban className="h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>Autorisation refusée</span>
        </span>
      );
    case 'autorisation_inactive':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-amber-300">
          <Clock className="h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>Autorisation inactive</span>
        </span>
      );
  }
}

export function SeverityText({ severity }: { severity: AuditFindingSeverity }) {
  switch (severity) {
    case 'Critique':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-red-300">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>Critique</span>
        </span>
      );
    case 'Élevé':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>Élevé</span>
        </span>
      );
    case 'Moyen':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
          <span>Moyen</span>
        </span>
      );
    case 'Faible':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-slate-300">
          <Info className="h-3.5 w-3.5 shrink-0 text-slate-400" />
          <span>Faible</span>
        </span>
      );
    case 'Informatif':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium text-slate-400">
          <Info className="h-3.5 w-3.5 shrink-0 text-slate-500" />
          <span>Informatif</span>
        </span>
      );
  }
}
