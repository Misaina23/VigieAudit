import type { RawScanFinding, ScanProfileId } from '@shared/types/audit';
import type { SafeCheckContext, SafeCheckModule } from './types';
import { throwIfAborted } from './types';
import { httpHeadersCheckModule, httpSurfaceCheckModule } from './httpHeaders';
import { tlsChecksModule } from './tls';
import { dnsChecksModule } from './dns';

const ALL_MODULES: Record<string, SafeCheckModule> = {
  dns_defensive: dnsChecksModule,
  tls_defensive: tlsChecksModule,
  http_headers_defensive: httpHeadersCheckModule,
  http_surface_defensive: httpSurfaceCheckModule,
};

export {
  SafeCheckModule,
  httpHeadersCheckModule,
  httpSurfaceCheckModule,
  tlsChecksModule,
  dnsChecksModule,
};

export const SAFE_CHECK_PROFILES: Record<
  ScanProfileId,
  {
    label: string;
    modules: string[];
    rateLimitRps: number;
    maxRateLimitRps: number;
    riskLevel: 'Nul' | 'Faible' | 'Modéré';
    estimatedDuration: string;
    description: string;
  }
> = {
  passive_deep: {
    label: 'Reconnaissance passive approfondie (DNS & TLS)',
    modules: ['dns_defensive', 'tls_defensive'],
    rateLimitRps: 2,
    maxRateLimitRps: 2,
    riskLevel: 'Nul',
    estimatedDuration: '5 – 15 secondes',
    description:
      'Résolution DNS (SPF, DMARC, CAA) et inspection du certificat TLS avec épinglage IP. Aucun chemin applicatif n’est sondé.',
  },
  active_light: {
    label: 'Vérifications HTTP défensives légères',
    modules: ['dns_defensive', 'tls_defensive', 'http_headers_defensive'],
    rateLimitRps: 2,
    maxRateLimitRps: 3,
    riskLevel: 'Faible',
    estimatedDuration: '10 – 25 secondes',
    description:
      'Ajoute l’analyse des en-têtes de sécurité, drapeaux de cookies, politique CORS, redirection HTTPS et méthodes OPTIONS sur l’URL autorisée.',
  },
  active_full: {
    label: 'Vérifications défensives complètes (surface & gouvernance)',
    modules: ['dns_defensive', 'tls_defensive', 'http_headers_defensive', 'http_surface_defensive'],
    rateLimitRps: 1,
    maxRateLimitRps: 3,
    riskLevel: 'Faible',
    estimatedDuration: '20 – 45 secondes',
    description:
      'Inclut en plus le contrôle cadencé (rate-limit respecté) des expositions publiques courantes (/.env, /.git/, security.txt).',
  },
};

export function buildScanContext(
  targetUrl: string,
  resolvedIp: string,
  rateLimitRps = 2,
  signal?: AbortSignal,
): SafeCheckContext {
  const parsed = new URL(targetUrl);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  return {
    targetUrl,
    hostname,
    hostHeader: parsed.host,
    resolvedIp,
    protocol: parsed.protocol,
    port: Number(parsed.port) || (parsed.protocol === 'https:' ? 443 : 80),
    pathname: `${parsed.pathname || '/'}${parsed.search || ''}`,
    rateLimitRps: Math.max(1, Math.min(5, rateLimitRps)),
    signal,
  };
}

export async function runSafeChecks(
  targetUrl: string,
  options: {
    profileId?: ScanProfileId;
    resolvedIp: string;
    rateLimitRps?: number;
    signal?: AbortSignal;
    onProgress?: (progress: number, step: string) => void;
  },
): Promise<{
  findings: RawScanFinding[];
  executedChecks: string[];
  skippedChecks: string[];
  modules: Array<{ id: string; label: string; findingCount: number }>;
}> {
  const profileId = options.profileId || 'passive_deep';
  const profile = SAFE_CHECK_PROFILES[profileId];
  const ctx = buildScanContext(
    targetUrl,
    options.resolvedIp,
    options.rateLimitRps ?? profile.rateLimitRps,
    options.signal,
  );

  const selectedModules = profile.modules
    .map((id) => ALL_MODULES[id])
    .filter((mod): mod is SafeCheckModule => Boolean(mod));

  const allFindings: RawScanFinding[] = [];
  const executedChecks: string[] = [];
  const skippedChecks: string[] = [];
  const moduleResults: Array<{ id: string; label: string; findingCount: number }> = [];

  for (let i = 0; i < selectedModules.length; i++) {
    const mod = selectedModules[i];
    throwIfAborted(options.signal);
    const pct = Math.round(((i + 0.2) / selectedModules.length) * 90);
    options.onProgress?.(pct, mod.label);

    try {
      const findings = await mod.run(ctx);
      allFindings.push(...findings);
      executedChecks.push(mod.id);
      moduleResults.push({ id: mod.id, label: mod.label, findingCount: findings.length });
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw err;
      }
      skippedChecks.push(mod.id);
      moduleResults.push({ id: mod.id, label: mod.label, findingCount: 0 });
    }
  }

  // Reassign deterministic unique IDs across executed modules
  const normalizedFindings = allFindings.map((finding, idx) => ({
    ...finding,
    id: `SAFE-${String(idx + 1).padStart(3, '0')}`,
  }));

  options.onProgress?.(100, 'Vérifications terminées');
  return {
    findings: normalizedFindings,
    executedChecks,
    skippedChecks,
    modules: moduleResults,
  };
}
