import dns from 'node:dns/promises';
import net from 'node:net';
import type { RawScanFinding } from '@shared/types/audit';
import type { SafeCheckContext, SafeCheckModule } from './types';
import { buildFinding } from './types';

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.toLowerCase().trim();
  if (net.isIPv4(normalized)) {
    return isPrivateOrReservedIpv4(normalized);
  }
  if (net.isIPv6(normalized)) {
    if (normalized === '::1' || normalized === '::') return true;
    if (normalized.startsWith('fe80:') || normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice(7);
      if (net.isIPv4(mapped)) return isPrivateOrReservedIpv4(mapped);
    }
    return false;
  }
  return true;
}

async function resolveTxtStrings(domain: string): Promise<string[]> {
  try {
    const records = await dns.resolveTxt(domain);
    return records.map((chunks) => chunks.join(''));
  } catch {
    return [];
  }
}

export async function dnsCheck(ctx: SafeCheckContext): Promise<RawScanFinding[]> {
  const findings: RawScanFinding[] = [];
  let index = 1;

  try {
    // If it's an IP, check if private
    if (net.isIP(ctx.hostname) && isPrivateOrReservedIp(ctx.hostname)) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Adresse IP privée ou réservée ciblée',
        category: 'Hygiène DNS',
        rawSeverity: 'Élevé',
        portOrPath: `DNS/${ctx.hostname}`,
        evidence: `L'adresse IP ${ctx.hostname} est privée ou réservée. L'audit ne doit pas cibler des réseaux internes.`,
      }));
      return findings;
    }

    // DNS resolution for non-IP hostnames
    if (!net.isIP(ctx.hostname)) {
      const aRecs = await dns.resolve4(ctx.hostname).catch(() => [] as string[]);
      const aaaaRecs = await dns.resolve6(ctx.hostname).catch(() => [] as string[]);
      const allIps = [...aRecs, ...aaaaRecs];

      const privateIps = allIps.filter((ip) => isPrivateOrReservedIp(ip));
      if (privateIps.length > 0) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Résolution DNS vers une adresse IP privée ou réservée',
          category: 'Hygiène DNS',
          rawSeverity: 'Élevé',
          portOrPath: `DNS/${ctx.hostname}`,
          evidence: `Le domaine ${ctx.hostname} résout vers des IP privées/réservées : ${privateIps.join(', ')}. Risque SSRF.`,
        }));
      }

      if (allIps.length === 0) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Aucun enregistrement DNS A/AAAA résolu',
          category: 'Hygiène DNS',
          rawSeverity: 'Informatif',
          portOrPath: `DNS/${ctx.hostname}`,
          evidence: `Le domaine ${ctx.hostname} ne résout pas vers une adresse IP publique.`,
        }));
      }
    }

    // SPF check
    const txtRecs = await resolveTxtStrings(ctx.hostname);
    const hasSpf = txtRecs.some((t) => t.toLowerCase().includes('v=spf1'));
    if (!hasSpf) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Enregistrement DNS SPF manquant',
        category: 'Hygiène DNS',
        rawSeverity: 'Faible',
        portOrPath: 'DNS/TXT',
        evidence: `Aucune politique v=spf1 détectée dans les enregistrements TXT de ${ctx.hostname}.`,
        cveOrCwe: 'CWE-290',
      }));
    }

    // DMARC check
    const dmarcTxt = await resolveTxtStrings(`_dmarc.${ctx.hostname}`);
    const dmarcRecord = dmarcTxt.find((t) => t.toLowerCase().includes('v=dmarc1'));
    if (!dmarcRecord) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Enregistrement DNS DMARC manquant',
        category: 'Hygiène DNS',
        rawSeverity: 'Faible',
        portOrPath: 'DNS/TXT',
        evidence: `Aucune politique v=dmarc1 détectée sur _dmarc.${ctx.hostname}.`,
      }));
    } else if (/p\s*=\s*none\b/i.test(dmarcRecord)) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Politique DMARC en mode observation uniquement (p=none)',
        category: 'Hygiène DNS',
        rawSeverity: 'Informatif',
        portOrPath: 'DNS/TXT',
        evidence: `Enregistrement _dmarc.${ctx.hostname} détecté avec p=none : la politique n’applique ni quarantaine ni rejet.`,
      }));
    }

    // CAA record check (certificate authority authorization)
    if (!net.isIP(ctx.hostname)) {
      try {
        const caaRecords = await dns.resolveCaa(ctx.hostname);
        if (!caaRecords || caaRecords.length === 0) {
          findings.push(buildFinding({
            sourceTool: 'safe_checks',
            index: index++,
            title: 'Aucun enregistrement DNS CAA configuré',
            category: 'Hygiène DNS',
            rawSeverity: 'Informatif',
            portOrPath: 'DNS/CAA',
            evidence: `Aucun enregistrement CAA n’encadre les autorités de certification autorisées pour ${ctx.hostname}.`,
          }));
        }
      } catch {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Aucun enregistrement DNS CAA configuré',
          category: 'Hygiène DNS',
          rawSeverity: 'Informatif',
          portOrPath: 'DNS/CAA',
          evidence: `Aucune contrainte CAA détectée pour ${ctx.hostname}.`,
        }));
      }
    }

  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') throw err;
    findings.push(buildFinding({
      sourceTool: 'safe_checks',
      index: index++,
      title: 'Échec de la vérification DNS',
      category: 'Hygiène DNS',
      rawSeverity: 'Informatif',
      portOrPath: `DNS/${ctx.hostname}`,
      evidence: err instanceof Error ? err.message : 'Erreur inconnue lors de la résolution DNS.',
    }));
  }

  return findings;
}

export const dnsChecksModule: SafeCheckModule = {
  id: 'dns_defensive',
  label: 'Vérifications DNS défensives (résolution, SPF, DMARC, IP privée)',
  run: async (ctx) => {
    return dnsCheck(ctx);
  },
};
