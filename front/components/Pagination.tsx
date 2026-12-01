import { ChevronLeft, ChevronRight } from 'lucide-react';

interface PaginationProps {
  currentPage: number;
  totalPages: number;
  onPageChange: (page: number) => void;
  pageSize: number;
  totalItems: number;
}

export function Pagination({
  currentPage,
  totalPages,
  onPageChange,
  pageSize,
  totalItems,
}: PaginationProps) {
  if (totalPages <= 1) return null;

  const start = (currentPage - 1) * pageSize + 1;
  const end = Math.min(currentPage * pageSize, totalItems);

  return (
    <div className="flex items-center justify-between gap-4 pt-4 border-t border-slate-800">
      <div className="text-xs text-slate-400 font-mono tabular-nums">
        Affichage {start} à {end} sur {totalItems}
      </div>
      <div className="inline-flex items-center gap-1 text-sm">
        <button
          type="button"
          disabled={currentPage === 1}
          aria-label="Page précédente"
          onClick={() => onPageChange(currentPage - 1)}
          className="px-2.5 py-1.5 rounded border border-slate-700/80 bg-[#0b101b] text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
        </button>
        <span className="px-2.5 py-1.5 text-xs font-mono font-medium tabular-nums text-slate-200">
          Page {currentPage} / {totalPages}
        </span>
        <button
          type="button"
          disabled={currentPage === totalPages}
          aria-label="Page suivante"
          onClick={() => onPageChange(currentPage + 1)}
          className="px-2.5 py-1.5 rounded border border-slate-700/80 bg-[#0b101b] text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer"
        >
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
