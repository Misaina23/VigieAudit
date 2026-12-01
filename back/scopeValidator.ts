import dns from 'node:dns/promises';
import net from 'node:net';
import type { ScopeValidationResult } from '@shared/types/audit';

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0) return true; // IETF protocol assignments
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && parts[2] === 100) return true; // documentation
  if (a === 203 && b === 0 && parts[2] === 113) return true; // documentation
  if (a >= 224) return true; // multicast/reserved
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.toLowerCase().trim();
  if (net.isIPv4(normalized)) {
    return isPrivateOrReservedIpv4(normalized);
  }
  if (net.isIPv6(normalized)) {
    if (
      normalized === '::1' ||
      normalized === '::' ||
      normalized.startsWith('ff') ||
      normalized.startsWith('2001:db8:')
    ) return true;
    if (normalized.startsWith('fe80:') || normalized.startsWith('fc') || normalized.startsWith('fd')) {
      return true;
    }
    if (normalized.startsWith('::ffff:') || normalized.startsWith('0:0:0:0:0:ffff:')) {
      const mapped = normalized.slice(normalized.lastIndexOf('ffff:') + 5);
      if (net.isIPv4(mapped)) return isPrivateOrReservedIpv4(mapped);
      const groups = mapped.split(':');
      if (groups.length === 2 && groups.every((group) => /^[0-9a-f]{1,4}$/.test(group))) {
        const value = (Number.parseInt(groups[0], 16) << 16) | Number.parseInt(groups[1], 16);
        const mappedIpv4 = [
          (value >>> 24) & 255,
          (value >>> 16) & 255,
          (value >>> 8) & 255,
          value & 255,
        ].join('.');
        return isPrivateOrReservedIpv4(mappedIpv4);
      }
    }
    return false;
  }
  return true;
}

function domainMatchesRule(hostname: string, rawRule: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  const rule = rawRule.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  if (!rule) return false;
  if (rule.startsWith('*.')) {
    const base = rule.slice(2);
    return host === base || host.endsWith(`.${base}`);
  }
  return host === rule || host.endsWith(`.${rule}`);
}

function targetHitsExclusion(parsedUrl: URL, rawExclusion: string): boolean {
  const excl = rawExclusion.trim().toLowerCase();
  if (!excl) return false;
  const host = parsedUrl.hostname.toLowerCase();
  const full = `${host}${parsedUrl.pathname.toLowerCase()}`;

  if (excl.startsWith('/')) {
    return parsedUrl.pathname.toLowerCase().startsWith(excl);
  }
  if (excl.includes('/')) {
    const cleaned = excl.replace(/^https?:\/\//, '');
    return full.startsWith(cleaned);
  }
  return domainMatchesRule(host, excl);
}

export async function validateTargetScope(
  targetUrl: string,
  authorizedDomains: string[],
  exclusions: string[],
): Promise<ScopeValidationResult> {
  const checkedAt = new Date().toISOString();
  let parsed: URL;
  try {
    parsed = new URL(targetUrl.trim());
  } catch {
    return {
      valid: false,
      reason: 'URL cible invalide. Format attendu : https://domaine.tld',
      resolvedIps: [],
      checkedAt,
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      reason: `Protocole non autorisé (${parsed.protocol}). Seuls HTTP et HTTPS sont acceptés.`,
      resolvedIps: [],
      checkedAt,
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (parsed.username || parsed.password) {
    return {
      valid: false,
      reason: 'Les identifiants intégrés à l’URL cible ne sont pas autorisés.',
      resolvedIps: [],
      checkedAt,
    };
  }
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    return {
      valid: false,
      reason: `Hôte interne ou boucle locale bloqué par la politique de sécurité (${hostname}).`,
      resolvedIps: [],
      checkedAt,
    };
  }

  if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
    return {
      valid: false,
      reason: `Adresse IP privée ou réservée bloquée (${hostname}).`,
      resolvedIps: [hostname],
      checkedAt,
    };
  }

  for (const excl of exclusions) {
    if (targetHitsExclusion(parsed, excl)) {
      return {
        valid: false,
        reason: `La cible correspond à une exclusion explicite déclarée (${excl}).`,
        resolvedIps: [],
        checkedAt,
      };
    }
  }

  const matchedRule = authorizedDomains.find((rule) => domainMatchesRule(hostname, rule));
  if (!matchedRule) {
    return {
      valid: false,
      reason: `Blocage strict : le domaine "${hostname}" ne correspond à aucun domaine autorisé dans la portée déclarée.`,
      resolvedIps: [],
      checkedAt,
    };
  }

  // DNS resolution check (also prevents SSRF to internal networks)
  const resolvedIps: string[] = [];
  if (net.isIP(hostname)) {
    resolvedIps.push(hostname);
  } else {
    try {
      const v4 = await dns.resolve4(hostname).catch(() => [] as string[]);
      const v6 = await dns.resolve6(hostname).catch(() => [] as string[]);
      resolvedIps.push(...v4, ...v6);
    } catch {
      // Non-fatal if offline or unresolved, handled below
    }
  }

  for (const ip of resolvedIps) {
    if (isPrivateOrReservedIp(ip)) {
      return {
        valid: false,
        reason: `Blocage SSRF : le domaine résout vers une adresse IP privée ou réservée (${ip}).`,
        resolvedIps,
        checkedAt,
      };
    }
  }

  if (resolvedIps.length === 0) {
    return {
      valid: false,
      reason: `Blocage SSRF : aucune adresse DNS publique vérifiable n’a été résolue pour "${hostname}".`,
      resolvedIps,
      checkedAt,
    };
  }

  return {
    valid: true,
    matchedRule,
    reason:
      resolvedIps.length > 0
        ? `Domaine "${hostname}" vérifié dans la portée (${matchedRule}) · IP publique résolue (${resolvedIps[0]}).`
        : `Domaine "${hostname}" conforme à la règle de portée "${matchedRule}" (vérification syntaxique et exclusions OK).`,
    resolvedIps,
    checkedAt,
  };
}

export interface FindingsScopeCheckResult {
  valid: boolean;
  reason?: string;
  blockedTargets: string[];
}

export function validateFindingsAgainstScope(
  findings: Array<{ portOrPath: string; affectedLocations?: string[] }>,
  authorizedDomains: string[],
  exclusions: string[],
): FindingsScopeCheckResult {
  const blockedTargets: string[] = [];

  for (const finding of findings) {
    const candidates = [
      finding.portOrPath,
      ...(finding.affectedLocations ?? []),
    ];

    for (const rawCandidate of candidates) {
      const candidate = rawCandidate.trim();
      if (!candidate) continue;

      let parsed: URL | null = null;
      if (/^https?:\/\//i.test(candidate)) {
        try {
          parsed = new URL(candidate);
        } catch {
          continue;
        }
      } else if (/^[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(\/.*)?$/i.test(candidate)) {
        try {
          parsed = new URL(`https://${candidate}`);
        } catch {
          continue;
        }
      }

      if (!parsed) continue;
      const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      const isExcluded = exclusions.some((excl) => targetHitsExclusion(parsed!, excl));
      const isAuthorized = authorizedDomains.some((rule) => domainMatchesRule(host, rule));

      if (!isAuthorized || isExcluded) {
        blockedTargets.push(candidate);
      }
    }
  }

  const uniqueBlocked = [...new Set(blockedTargets)].slice(0, 8);
  if (uniqueBlocked.length > 0) {
    return {
      valid: false,
      blockedTargets: uniqueBlocked,
      reason: `Import bloqué par le contrôle de portée : ${uniqueBlocked.join(', ')} est hors périmètre autorisé ou correspond à une exclusion.`,
    };
  }

  return { valid: true, blockedTargets: [] };
}
