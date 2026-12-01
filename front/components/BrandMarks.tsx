import { useEffect, useState } from 'react';

interface LogoProps {
  size?: number;
  className?: string;
}

/**
 * Monogramme vectoriel VA — VigieAudit
 * Géométrie angulaire de précision inspirée des emblèmes automobiles et de l'ingénierie défensive.
 */
export function VigieAuditLogo({ size = 32, className = '' }: LogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      <defs>
        <linearGradient id="va-frame-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3b82f6" />
          <stop offset="55%" stopColor="#60a5fa" />
          <stop offset="100%" stopColor="#f59e0b" />
        </linearGradient>
        <linearGradient id="va-bg-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#131c2e" />
          <stop offset="100%" stopColor="#090d16" />
        </linearGradient>
      </defs>

      {/* Octagonal precision chassis */}
      <path
        d="M20 5H44L59 20V44L44 59H20L5 44V20L20 5Z"
        fill="url(#va-bg-grad)"
        stroke="url(#va-frame-grad)"
        strokeWidth="2.4"
      />
      <path
        d="M21.5 9.5H42.5L54.5 21.5V42.5L42.5 54.5H21.5L9.5 42.5V21.5L21.5 9.5Z"
        stroke="#1e293b"
        strokeWidth="1.2"
      />

      {/* Precision V */}
      <path
        d="M15.5 21L24.5 43L33.5 21"
        stroke="#f8fafc"
        strokeWidth="4.2"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />

      {/* Interlocking A with cobalt apex */}
      <path
        d="M31.5 43L40.5 21L49.5 43"
        stroke="#60a5fa"
        strokeWidth="4.2"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />
      {/* Precision A crossbar */}
      <path
        d="M35.5 36H45.5"
        stroke="#f59e0b"
        strokeWidth="3"
        strokeLinecap="square"
      />
    </svg>
  );
}

/**
 * Monogramme vectoriel DM — DevMiaina
 */
export function DevMiainaLogo({ size = 24, className = '' }: LogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={className}
    >
      <rect
        x="2"
        y="2"
        width="44"
        height="44"
        rx="8"
        fill="#0b111e"
        stroke="#334155"
        strokeWidth="2"
      />
      {/* Letter D */}
      <path
        d="M10 14H16.5C20.6421 14 23.5 16.9 23.5 24C23.5 31.1 20.6421 34 16.5 34H10V14Z"
        stroke="#f8fafc"
        strokeWidth="3"
        strokeLinejoin="miter"
      />
      {/* Letter M */}
      <path
        d="M27.5 34V14L33.25 23.5L39 14V34"
        stroke="#3b82f6"
        strokeWidth="3"
        strokeLinecap="square"
        strokeLinejoin="miter"
      />
      <circle cx="33.25" cy="12" r="1.6" fill="#f59e0b" />
    </svg>
  );
}

export function DevMiainaSignature({
  compact = false,
  className = '',
}: {
  compact?: boolean;
  className?: string;
}) {
  return (
    <div className={`inline-flex items-center gap-2 text-slate-400 ${className}`}>
      <DevMiainaLogo size={compact ? 20 : 24} className="shrink-0" />
      <div className="leading-tight">
        <div className="text-[10px] uppercase tracking-[0.14em] text-slate-500">
          Développé par
        </div>
        <div className="font-display text-xs font-semibold tracking-tight text-slate-200">
          DevMiaina
        </div>
      </div>
    </div>
  );
}

interface IntroSplashProps {
  forceShow?: boolean;
  onComplete?: () => void;
}

const INTRO_SESSION_KEY = 'vigieaudit_va_intro_seen_v1';

/**
 * Animation d'ouverture avec le logo vectoriel VA au démarrage (inspirée des vitrines auto/studio).
 * Respecte prefers-reduced-motion et permet un passage instantané au clic.
 */
export function IntroSplash({ forceShow = false, onComplete }: IntroSplashProps) {
  const [visible, setVisible] = useState<boolean>(() => {
    if (forceShow) return true;
    if (typeof window === 'undefined') return false;
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return false;
    try {
      return window.sessionStorage.getItem(INTRO_SESSION_KEY) !== '1';
    } catch {
      return false;
    }
  });
  const [fading, setFading] = useState(false);

  useEffect(() => {
    if (forceShow) {
      setVisible(true);
      setFading(false);
    }
  }, [forceShow]);

  useEffect(() => {
    if (!visible) return;
    try {
      window.sessionStorage.setItem(INTRO_SESSION_KEY, '1');
    } catch {
      // Ignore storage failures
    }

    const fadeTimer = window.setTimeout(() => setFading(true), 1150);
    const doneTimer = window.setTimeout(() => {
      setVisible(false);
      onComplete?.();
    }, 1500);

    return () => {
      window.clearTimeout(fadeTimer);
      window.clearTimeout(doneTimer);
    };
  }, [visible, onComplete]);

  if (!visible) return null;

  const dismiss = () => {
    setFading(true);
    window.setTimeout(() => {
      setVisible(false);
      onComplete?.();
    }, 200);
  };

  return (
    <div
      role="status"
      aria-label="Chargement de VigieAudit"
      onClick={dismiss}
      className={`fixed inset-0 z-[100] flex flex-col items-center justify-center bg-[#070a11] px-6 transition-opacity duration-350 ${
        fading ? 'opacity-0 pointer-events-none' : 'opacity-100'
      }`}
    >
      {/* Subtle architectural grid */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-20"
        style={{
          backgroundImage:
            'linear-gradient(to right, rgba(148,163,184,0.08) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.08) 1px, transparent 1px)',
          backgroundSize: '48px 48px',
        }}
      />

      <div className="relative flex flex-col items-center text-center">
        {/* Animated VA vector emblem */}
        <div className="va-intro-emblem relative flex items-center justify-center">
          <svg
            width="108"
            height="108"
            viewBox="0 0 64 64"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            aria-hidden="true"
          >
            <defs>
              <linearGradient id="va-splash-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#3b82f6" />
                <stop offset="60%" stopColor="#93c5fd" />
                <stop offset="100%" stopColor="#f59e0b" />
              </linearGradient>
            </defs>
            <path
              className="va-draw-frame"
              d="M20 5H44L59 20V44L44 59H20L5 44V20L20 5Z"
              fill="#0b111e"
              stroke="url(#va-splash-grad)"
              strokeWidth="2.2"
            />
            <path
              className="va-draw-v"
              d="M15.5 21L24.5 43L33.5 21"
              stroke="#f8fafc"
              strokeWidth="4.2"
              strokeLinecap="square"
              strokeLinejoin="miter"
            />
            <path
              className="va-draw-a"
              d="M31.5 43L40.5 21L49.5 43"
              stroke="#60a5fa"
              strokeWidth="4.2"
              strokeLinecap="square"
              strokeLinejoin="miter"
            />
            <path
              className="va-draw-bar"
              d="M35.5 36H45.5"
              stroke="#f59e0b"
              strokeWidth="3"
              strokeLinecap="square"
            />
          </svg>
        </div>

        <div className="va-intro-wordmark mt-6 space-y-1.5">
          <div className="font-display text-2xl font-bold tracking-[0.22em] text-white uppercase">
            VigieAudit
          </div>
          <div className="text-xs tracking-[0.16em] text-slate-400 uppercase">
            Audit de sécurité web encadré
          </div>
        </div>

        <div className="va-intro-wordmark mt-10 flex items-center gap-2.5 rounded-md border border-slate-800/90 bg-[#0d1320] px-3.5 py-2">
          <DevMiainaLogo size={20} />
          <span className="text-xs text-slate-400">
            Par <span className="font-display font-semibold text-slate-100">DevMiaina</span>
          </span>
        </div>

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            dismiss();
          }}
          className="mt-6 text-[11px] font-medium tracking-wider uppercase text-slate-500 hover:text-slate-300 transition-colors cursor-pointer"
        >
          Passer
        </button>
      </div>
    </div>
  );
}
