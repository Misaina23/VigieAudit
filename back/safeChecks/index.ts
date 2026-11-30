import type { RawScanFinding, ScanProfileId } from '../../shared/types/audit.ts';
import type { SafeCheckContext, SafeCheckModule } from './types.ts';
import { httpChecksModule } from './httpHeaders.ts';
import { tlsChecksModule } from './tls.ts';
import { dnsChecksModule } from './dns.ts';

const MODULES: SafeCheckModule[] = [dnsChecksModule, tlsChecksModule, httpChecksModule];

export { SafeCheckModule, httpChecksModule, tlsChecksModule, dnsChecksModule, MODULES };

export function buildScanContext(targetUrl: string): SafeCheckContext {
  const parsed = new URL(targetUrl);
  return {
    targetUrl,
    hostname: parsed.hostname,
    protocol: parsed.protocol,
    port: Number(parsed.port) || (parsed.protocol === 'https:' ? 443 : 80),
    pathname: parsed.pathname || '/',
  };
}

export async function runSafeChecks(targetUrl: string): Promise<{
  findings: RawScanFinding[];
  executedChecks: string[];
  skippedChecks: string[];
  modules: Array<{ id: string; label: string; findingCount: number }>;
}> {
  const ctx = buildScanContext(targetUrl);
  const allFindings: RawScanFinding[] = [];
  const executedChecks: string[] = [];
  const skippedChecks: string[] = [];
    const moduleResults: Array<{ id: string; label: string; findingCount: number }> = [];

  for (const module of MODULES) {
    try {
      const findings = await module.run(ctx);
      allFindings.push(...findings);
      executedChecks.push(module.id);
      moduleResults.push({ id: module.id, label: module.label, findingCount: findings.length });
    } catch (err) {
      skippedChecks.push(module.id);
      moduleResults.push({ id: module.id, label: module.label, findingCount: 0 });
    }
  }

  return {
    findings: allFindings,
    executedChecks,
    skippedChecks,
    modules: moduleResults,
  };
}

export const SAFE_CHECK_PROFILES: Record<ScanProfileId, { label: string; modules: string[]; rateLimitRps: number; maxRateLimitRps: number }> = {
  passive_deep: {
    label: 'Reconnaissance passive approfondie',
    modules: ['dns_defensive', 'tls_defensive', 'http_defensive'],
    rateLimitRps: 2,
    maxRateLimitRps: 2,
  },
  active_light: {
    label: 'Scan actif léger (vérifications défensives uniquement)',
    modules: ['dns_defensive', 'tls_defensive', 'http_defensive'],
    rateLimitRps: 1,
    maxRateLimitRps: 1,
  },
  active_full: {
    label: 'Scan actif complet (vérifications défensives uniquement)',
    modules: ['dns_defensive', 'tls_defensive', 'http_defensive'],
    rateLimitRps: 1,
    maxRateLimitRps: 1,
  },
};
