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
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-800">
          <Clock className="w-3.5 h-3.5 shrink-0" />
          <span>Autorisation à valider</span>
        </span>
      );
    case 'en_cours':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-[#ebd1bf] bg-[#fbf0e7] px-2.5 py-1 text-[11px] font-semibold text-[#9b5638]">
          <Clock className="w-3.5 h-3.5 shrink-0" />
          <span>En cours</span>
        </span>
      );
    case 'planifiee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-800">
          <ShieldCheck className="w-3.5 h-3.5 shrink-0 text-emerald-600" />
          <span>Planifiée (Autorisée)</span>
        </span>
      );
    case 'terminee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-700">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          <span>Terminée</span>
        </span>
      );
    case 'bloquee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-semibold text-rose-700">
          <Ban className="w-3.5 h-3.5 shrink-0" />
          <span>Bloquée hors portée</span>
        </span>
      );
    case 'autorisation_refusee':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-semibold text-rose-700">
          <Ban className="w-3.5 h-3.5 shrink-0" />
          <span>Autorisation refusée</span>
        </span>
      );
    case 'autorisation_inactive':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-800">
          <Clock className="w-3.5 h-3.5 shrink-0" />
          <span>Autorisation inactive</span>
        </span>
      );
  }
}

export function SeverityText({ severity }: { severity: AuditFindingSeverity }) {
  switch (severity) {
    case 'Critique':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-semibold text-rose-700">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
          <span>Critique</span>
        </span>
      );
    case 'Élevé':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-700">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          <span>Élevé</span>
        </span>
      );
    case 'Moyen':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-700">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          <span>Moyen</span>
        </span>
      );
    case 'Faible':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-[#dce2d2] bg-[#f0f3eb] px-2.5 py-1 text-[11px] font-semibold text-[#526449]">
          <Info className="w-3.5 h-3.5 shrink-0 text-[#667b58]" />
          <span>Faible</span>
        </span>
      );
    case 'Informatif':
      return (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-semibold text-slate-500">
          <Info className="w-3.5 h-3.5 shrink-0" />
          <span>Informatif</span>
        </span>
      );
  }
}
