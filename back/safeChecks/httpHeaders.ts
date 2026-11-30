import http from 'node:http';
import https from 'node:https';
import type { RawScanFinding } from '../../shared/types/audit.ts';
import type { SafeCheckContext, SafeCheckModule } from './types.ts';
import { buildFinding } from './types.ts';

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
] as const;

const SENSITIVE_PATHS = [
  '/.env',
  '/.git/',
  '/.svn/',
  '/.htaccess',
  '/phpinfo.php',
  '/server-status',
  '/.well-known/security.txt',
] as const;

function request(
  url: string,
  method = 'GET',
  timeoutMs = 8000,
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method,
        timeout: timeoutMs,
        headers: {
          'User-Agent': 'VigieAudit-SafeChecks/1.0 (+authorized-security-audit)',
          Accept: '*/*',
          Connection: 'close',
        },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => {
          body += chunk.toString();
        });
        res.on('end', () => {
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, body });
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error('Délai de requête dépassé'));
    });
    req.on('error', reject);
  });
}

export async function httpHeadersCheck(ctx: SafeCheckContext): Promise<RawScanFinding[]> {
  const findings: RawScanFinding[] = [];
  let index = 1;

  try {
    const { statusCode, headers } = await request(`${ctx.protocol}//${ctx.hostname}${ctx.pathname || '/'}`);

    const missingHeaders: string[] = [];
    const weakHeaders: Array<{ name: string; value: string }> = [];
    const exposedHeaders: Array<{ name: string; value: string }> = [];

    for (const h of SECURITY_HEADERS) {
      const value = headers[h];
      if (!value) {
        missingHeaders.push(h);
      } else if (h === 'content-security-policy' && String(value).includes('unsafe-inline')) {
        weakHeaders.push({ name: h, value: String(value) });
      } else if (h === 'strict-transport-security' && !String(value).includes('max-age=')) {
        weakHeaders.push({ name: h, value: String(value) });
      }
    }

    if (missingHeaders.length > 0) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'En-têtes de sécurité HTTP manquants',
        category: 'Configuration HTTP',
        rawSeverity: 'Moyen',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `En-têtes absents : ${missingHeaders.join(', ')}. Le navigateur n’a pas de contrainte déclarée pour restreindre l’exécution de scripts, l’intégration en iframe ou le type de contenu.`,
        cveOrCwe: 'CWE-693',
      }));
    }

    for (const w of weakHeaders) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: `Politque ${w.name} permissive`,
        category: 'Configuration HTTP',
        rawSeverity: 'Faible',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `En-tête ${w.name} présent mais permissif : ${w.value}.`,
      }));
    }

    const server = headers['server'];
    const poweredBy = headers['x-powered-by'];
    if (server) {
      exposedHeaders.push({ name: 'Server', value: String(server) });
    }
    if (poweredBy) {
      exposedHeaders.push({ name: 'X-Powered-By', value: String(poweredBy) });
    }

    if (exposedHeaders.length > 0) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Divulgation de bannière technique',
        category: 'Fuite d’information',
        rawSeverity: 'Informatif',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `En-têtes exposés : ${exposedHeaders.map((h) => `${h.name}: ${h.value}`).join('; ')}.`,
        cveOrCwe: 'CWE-200',
      }));
    }

    const setCookie = headers['set-cookie'];
    if (setCookie) {
      const cookies = Array.isArray(setCookie) ? setCookie : [String(setCookie)];
      for (const raw of cookies) {
        const name = String(raw).split(';')[0]?.split('=')[0] || 'cookie';
        const lower = String(raw).toLowerCase();
        const issues: string[] = [];
        if (!lower.includes('httponly')) issues.push('HttpOnly absent');
        if (!lower.includes('secure') && ctx.protocol === 'https:') issues.push('Secure absent');
        const sameSiteMatch = lower.match(/samesite=([^;]+)/);
        if (!sameSiteMatch) issues.push('SameSite absent');
        if (issues.length > 0) {
          findings.push(buildFinding({
            sourceTool: 'safe_checks',
            index: index++,
            title: `Drapeaux de sécurité incomplets sur le cookie "${name}"`,
            category: 'Gestion de session',
            rawSeverity: 'Moyen',
            portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
            evidence: `Cookie ${name} : ${issues.join(', ')}.`,
            cveOrCwe: 'CWE-614',
          }));
        }
      }
    }

    if (statusCode >= 400 && statusCode < 600) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: `Réponse HTTP ${statusCode} sur la cible`,
        category: 'Disponibilité',
        rawSeverity: 'Informatif',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `La requête GET sur ${ctx.pathname || '/'} a retourné le statut HTTP ${statusCode}.`,
      }));
    }
  } catch (err) {
    findings.push(buildFinding({
      sourceTool: 'safe_checks',
      index: index++,
      title: 'Échec de la requête HTTP de vérification',
      category: 'Réseau',
      rawSeverity: 'Informatif',
      portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
      evidence: err instanceof Error ? err.message : 'Erreur inconnue lors de la requête HTTP.',
    }));
  }

  return findings;
}

export async function httpMethodsCheck(ctx: SafeCheckContext): Promise<RawScanFinding[]> {
  const findings: RawScanFinding[] = [];
  let index = 1;

  try {
    const { statusCode, headers } = await request(`${ctx.protocol}//${ctx.hostname}${ctx.pathname || '/'}`, 'OPTIONS');
    const allow = headers['allow'] || headers['Access-Control-Allow-Methods'];
    const methods = allow ? String(allow).split(',').map((m) => m.trim()).filter(Boolean) : [];

    const dangerous = ['PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT'];
    const exposed = methods.filter((m) => dangerous.includes(m.toUpperCase()));

    if (exposed.length > 0) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Méthodes HTTP potentiellement dangereuses exposées',
        category: 'Configuration HTTP',
        rawSeverity: 'Faible',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `Méthodes déclarées : ${methods.join(', ') || 'aucune'}. Méthodes sensibles détectées : ${exposed.join(', ')}.`,
        cveOrCwe: 'CWE-668',
      }));
    } else if (statusCode >= 200 && statusCode < 300) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Méthodes HTTP OPTIONS autorisées',
        category: 'Configuration HTTP',
        rawSeverity: 'Informatif',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `OPTIONS retourné ${statusCode}. Méthodes : ${methods.join(', ') || 'aucune'}.`,
      }));
    }
  } catch (err) {
    findings.push(buildFinding({
      sourceTool: 'safe_checks',
      index: index++,
      title: 'Échec de la requête OPTIONS',
      category: 'Réseau',
      rawSeverity: 'Informatif',
      portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
      evidence: err instanceof Error ? err.message : 'Erreur inconnue.',
    }));
  }

  return findings;
}

export async function sensitivePathsCheck(ctx: SafeCheckContext): Promise<RawScanFinding[]> {
  const findings: RawScanFinding[] = [];
  let index = 1;

  for (const path of SENSITIVE_PATHS) {
    try {
      const { statusCode } = await request(`${ctx.protocol}//${ctx.hostname}${path}`, 'GET', 5000);
      if (statusCode === 200 || statusCode === 301 || statusCode === 302) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: `Chemin sensible accessible : ${path}`,
          category: 'Fuite d’information',
          rawSeverity: 'Faible',
          portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${path}`,
          evidence: `La requête GET sur ${path} a retourné le statut HTTP ${statusCode}. Ce chemin peut exposer des informations techniques ou de configuration.`,
        }));
      }
    } catch {
      // Ignore individual path failures; they are optional probes
    }
  }

  return findings;
}

export const httpChecksModule: SafeCheckModule = {
  id: 'http_defensive',
  label: 'Vérifications HTTP défensives (en-têtes, méthodes, chemins)',
  run: async (ctx) => {
    const findings = [
      ...(await httpHeadersCheck(ctx)),
      ...(await httpMethodsCheck(ctx)),
      ...(await sensitivePathsCheck(ctx)),
    ];
    return findings;
  },
};
