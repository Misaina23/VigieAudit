import type { RawScanFinding } from '../../shared/types/audit.ts';

export interface SafeCheckContext {
  targetUrl: string;
  hostname: string;
  protocol: string;
  port: number;
  pathname: string;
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
