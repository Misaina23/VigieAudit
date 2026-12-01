import type { RawScanFinding } from '@shared/types/audit';

export interface SafeCheckContext {
  targetUrl: string;
  hostname: string;
  hostHeader: string;
  resolvedIp: string;
  protocol: string;
  port: number;
  pathname: string;
  rateLimitRps: number;
  signal?: AbortSignal;
}

export interface SafeCheckResult {
  findings: RawScanFinding[];
  executedChecks: string[];
  skippedChecks: string[];
}

export interface SafeCheckModule {
  id: string;
  label: string;
  run: (ctx: SafeCheckContext) => Promise<RawScanFinding[]>;
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const err = new Error('Exécution interrompue par arrêt d’urgence.');
    err.name = 'AbortError';
    throw err;
  }
}

export async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  throwIfAborted(signal);
  if (ms <= 0) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      const err = new Error('Exécution interrompue par arrêt d’urgence.');
      err.name = 'AbortError';
      reject(err);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export function findingId(sourceTool: string, index: number): string {
  return `${sourceTool.toUpperCase()}-${String(index).padStart(3, '0')}`;
}

export function buildFinding({
  sourceTool,
  index,
  title,
  category,
  rawSeverity,
  portOrPath,
  evidence,
  cveOrCwe,
  affectedLocations,
}: {
  sourceTool: string;
  index: number;
  title: string;
  category: string;
  rawSeverity: RawScanFinding['rawSeverity'];
  portOrPath: string;
  evidence: string;
  cveOrCwe?: string;
  affectedLocations?: string[];
}): RawScanFinding {
  return {
    id: findingId(sourceTool, index),
    sourceTool: sourceTool as RawScanFinding['sourceTool'],
    title,
    category,
    rawSeverity,
    portOrPath,
    evidence,
    ...(cveOrCwe ? { cveOrCwe } : {}),
    ...(affectedLocations && affectedLocations.length > 0 ? { affectedLocations } : {}),
  };
}
