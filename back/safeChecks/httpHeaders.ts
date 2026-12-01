import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { RawScanFinding } from '@shared/types/audit';
import type { SafeCheckContext, SafeCheckModule } from './types';
import { buildFinding, sleepWithAbort, throwIfAborted } from './types';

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
  '/robots.txt',
  '/.well-known/security.txt',
] as const;

function pinnedRequest(
  ctx: SafeCheckContext,
  pathAndQuery: string,
  method = 'GET',
  timeoutMs = 8000,
  extraHeaders: Record<string, string> = {},
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  throwIfAborted(ctx.signal);
  return new Promise((resolve, reject) => {
    const lib = ctx.protocol === 'https:' ? https : http;
    const isIpHost = net.isIP(ctx.hostname) !== 0;

    const req = lib.request(
      {
        protocol: ctx.protocol,
        hostname: ctx.resolvedIp,
        port: ctx.port,
        path: pathAndQuery,
        method,
        timeout: timeoutMs,
        ...(ctx.protocol === 'https:' && !isIpHost
          ? {
              servername: ctx.hostname,
              checkServerIdentity: (_host: string, certificate: tls.PeerCertificate) =>
                tls.checkServerIdentity(ctx.hostname, certificate),
            }
          : {}),
        headers: {
          Host: ctx.hostHeader,
          'User-Agent': 'VigieAudit-SafeChecks/1.1 (+authorized-security-audit)',
          Accept: '*/*',
          Connection: 'close',
          ...extraHeaders,
        },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => {
          if (body.length < 24_000) {
            body += chunk.toString().slice(0, 24_000 - body.length);
          }
        });
        res.on('end', () => {
          ctx.signal?.removeEventListener('abort', onAbort);
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, body });
        });
      },
    );

    const onAbort = () => {
      const err = new Error('Exécution interrompue par arrêt d’urgence.');
      err.name = 'AbortError';
      req.destroy(err);
    };
    ctx.signal?.addEventListener('abort', onAbort, { once: true });

    req.on('timeout', () => {
      ctx.signal?.removeEventListener('abort', onAbort);
      req.destroy(new Error('Délai de requête dépassé'));
    });
    req.on('error', (err) => {
      ctx.signal?.removeEventListener('abort', onAbort);
      reject(err);
    });
    req.end();
  });
}

export interface PassiveHtmlObservation {
  title: string;
  category: string;
  rawSeverity: RawScanFinding['rawSeverity'];
  evidence: string;
  cveOrCwe?: string;
}

export function analyzePassiveHtmlDefenses(htmlBody: string): PassiveHtmlObservation[] {
  const observations: PassiveHtmlObservation[] = [];
  if (!htmlBody || !/<[a-z]/i.test(htmlBody)) {
    return observations;
  }

  const externalScriptsWithoutSri: string[] = [];
  const scriptRegex = /<script\b([^>]*)\bsrc\s*=\s*["'](https?:\/\/[^"']+)["']([^>]*)>/gi;
  let scriptMatch: RegExpExecArray | null;
  while ((scriptMatch = scriptRegex.exec(htmlBody)) !== null) {
    const attrs = `${scriptMatch[1]} ${scriptMatch[3]}`;
    const src = scriptMatch[2];
    if (!/\bintegrity\s*=/i.test(attrs)) {
      externalScriptsWithoutSri.push(src);
    }
  }

  if (externalScriptsWithoutSri.length > 0) {
    observations.push({
      title: 'Scripts externes sans attribut Subresource Integrity (SRI)',
      category: 'Intégrité logicielle',
      rawSeverity: 'Faible',
      evidence: `${externalScriptsWithoutSri.length} script(s) tiers chargé(s) sans attribut integrity= : ${externalScriptsWithoutSri.slice(0, 3).join(', ')}.`,
      cveOrCwe: 'CWE-353',
    });
  }

  const unsafeBlankLinks: string[] = [];
  const anchorRegex = /<a\b([^>]*\btarget\s*=\s*["']_blank["'][^>]*)>/gi;
  let anchorMatch: RegExpExecArray | null;
  while ((anchorMatch = anchorRegex.exec(htmlBody)) !== null) {
    const attrs = anchorMatch[1];
    const relMatch = attrs.match(/\brel\s*=\s*["']([^"']+)["']/i);
    const relValue = relMatch?.[1]?.toLowerCase() ?? '';
    if (!relValue.includes('noopener') && !relValue.includes('noreferrer')) {
      const hrefMatch = attrs.match(/\bhref\s*=\s*["']([^"']+)["']/i);
      unsafeBlankLinks.push(hrefMatch?.[1] || '(lien sans href)');
    }
  }

  if (unsafeBlankLinks.length > 0) {
    observations.push({
      title: 'Liens target="_blank" sans protection rel="noopener"',
      category: 'Sécurité côté client',
      rawSeverity: 'Informatif',
      evidence: `${unsafeBlankLinks.length} lien(s) ouvrant un nouvel onglet sans rel="noopener" ni "noreferrer" (ex. ${unsafeBlankLinks.slice(0, 3).join(', ')}).`,
      cveOrCwe: 'CWE-1022',
    });
  }

  return observations;
}

export async function httpHeadersCheck(ctx: SafeCheckContext): Promise<RawScanFinding[]> {
  const findings: RawScanFinding[] = [];
  let index = 1;

  try {
    const { statusCode, headers, body } = await pinnedRequest(
      ctx,
      ctx.pathname || '/',
      'GET',
      8000,
      { Origin: 'https://cors-probe.invalid' },
    );

    const missingHeaders: string[] = [];
    const weakHeaders: Array<{ name: string; value: string; reason: string; cwe?: string }> = [];
    const exposedHeaders: Array<{ name: string; value: string }> = [];

    for (const h of SECURITY_HEADERS) {
      const value = headers[h];
      if (!value) {
        missingHeaders.push(h);
        continue;
      }
      const strValue = String(value);
      if (h === 'content-security-policy') {
        const reasons: string[] = [];
        if (/['"]unsafe-inline['"]/i.test(strValue)) reasons.push("'unsafe-inline'");
        if (/['"]unsafe-eval['"]/i.test(strValue)) reasons.push("'unsafe-eval'");
        if (/(?:default-src|script-src)[^;]*\s\*(?:\s|;|$)/i.test(strValue)) reasons.push('joker *');
        if (reasons.length > 0) {
          weakHeaders.push({
            name: h,
            value: strValue,
            reason: `directives permissives (${reasons.join(', ')})`,
            cwe: 'CWE-693',
          });
        }
      } else if (h === 'strict-transport-security') {
        const maxAgeMatch = strValue.match(/max-age\s*=\s*(\d+)/i);
        if (!maxAgeMatch) {
          weakHeaders.push({
            name: h,
            value: strValue,
            reason: 'paramètre max-age absent',
            cwe: 'CWE-523',
          });
        } else if (Number(maxAgeMatch[1]) < 15_552_000) {
          weakHeaders.push({
            name: h,
            value: strValue,
            reason: `durée max-age inférieure à 6 mois (${maxAgeMatch[1]} s)`,
            cwe: 'CWE-523',
          });
        }
      } else if (h === 'x-content-type-options' && strValue.trim().toLowerCase() !== 'nosniff') {
        weakHeaders.push({
          name: h,
          value: strValue,
          reason: 'valeur attendue "nosniff"',
          cwe: 'CWE-16',
        });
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
        title: `Politique ${w.name} permissive`,
        category: 'Configuration HTTP',
        rawSeverity: 'Faible',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `En-tête ${w.name} présent mais faible (${w.reason}) : ${w.value}.`,
        ...(w.cwe ? { cveOrCwe: w.cwe } : {}),
      }));
    }

    for (const htmlObs of analyzePassiveHtmlDefenses(body)) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: htmlObs.title,
        category: htmlObs.category,
        rawSeverity: htmlObs.rawSeverity,
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: htmlObs.evidence,
        ...(htmlObs.cveOrCwe ? { cveOrCwe: htmlObs.cveOrCwe } : {}),
      }));
    }

    // Check CORS misconfigurations (reflected arbitrary Origin or wildcard with credentials)
    const acao = headers['access-control-allow-origin']
      ? String(headers['access-control-allow-origin']).trim()
      : '';
    const acac = headers['access-control-allow-credentials']
      ? String(headers['access-control-allow-credentials']).trim().toLowerCase() === 'true'
      : false;
    if (acao === 'https://cors-probe.invalid' || (acao === '*' && acac)) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Politique CORS permissive ou reflétant une origine tierce',
        category: 'Configuration HTTP',
        rawSeverity: acac ? 'Élevé' : 'Moyen',
        portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
        evidence: `Access-Control-Allow-Origin: ${acao}${acac ? ' avec Access-Control-Allow-Credentials: true' : ''}.`,
        cveOrCwe: 'CWE-942',
      }));
    }

    // Check redirect behavior when target is HTTP
    if (ctx.protocol === 'http:' && statusCode >= 300 && statusCode < 400) {
      const location = String(headers['location'] ?? '');
      if (!location.toLowerCase().startsWith('https://')) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Redirection HTTP ne basculant pas vers HTTPS',
          category: 'Transport & Chiffrement',
          rawSeverity: 'Moyen',
          portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${ctx.pathname || '/'}`,
          evidence: `Redirection ${statusCode} vers "${location || 'non précisée'}" sans passage explicite à HTTPS.`,
          cveOrCwe: 'CWE-319',
        }));
      }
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
    if (err instanceof Error && err.name === 'AbortError') throw err;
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
    await sleepWithAbort(Math.ceil(1000 / Math.max(1, ctx.rateLimitRps)), ctx.signal);
    const { statusCode, headers } = await pinnedRequest(ctx, ctx.pathname || '/', 'OPTIONS');
    const allow = headers['allow'] || headers['access-control-allow-methods'];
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
    if (err instanceof Error && err.name === 'AbortError') throw err;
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
  const delayMs = Math.ceil(1000 / Math.max(1, ctx.rateLimitRps));

  for (const probePath of SENSITIVE_PATHS) {
    await sleepWithAbort(delayMs, ctx.signal);
    try {
      const { statusCode } = await pinnedRequest(ctx, probePath, 'GET', 5000);
      if (probePath === '/.well-known/security.txt') {
        if (statusCode === 404) {
          findings.push(buildFinding({
            sourceTool: 'safe_checks',
            index: index++,
            title: 'Fichier /.well-known/security.txt absent',
            category: 'Gouvernance & Signalement',
            rawSeverity: 'Informatif',
            portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${probePath}`,
            evidence: 'Aucun fichier security.txt publié pour orienter les signalements de vulnérabilités.',
          }));
        }
        continue;
      }
      if (probePath === '/robots.txt') {
        continue;
      }
      if (statusCode === 200) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: `Chemin sensible accessible : ${probePath}`,
          category: 'Fuite d’information',
          rawSeverity: 'Moyen',
          portOrPath: `${ctx.protocol.toUpperCase()}/${ctx.port}${probePath}`,
          evidence: `La requête GET (IP épinglée ${ctx.resolvedIp}) sur ${probePath} a retourné HTTP ${statusCode}. Vérifiez que ce fichier technique ou de configuration n’est pas exposé publiquement.`,
          cveOrCwe: 'CWE-200',
        }));
      }
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
    }
  }

  return findings;
}

export const httpHeadersCheckModule: SafeCheckModule = {
  id: 'http_headers_defensive',
  label: 'Vérifications HTTP légères (en-têtes, CORS, cookies, redirection, OPTIONS)',
  run: async (ctx) => {
    return [
      ...(await httpHeadersCheck(ctx)),
      ...(await httpMethodsCheck(ctx)),
    ];
  },
};

export const httpSurfaceCheckModule: SafeCheckModule = {
  id: 'http_surface_defensive',
  label: 'Vérifications de surface HTTP bornées (fichiers sensibles & security.txt)',
  run: async (ctx) => {
    return sensitivePathsCheck(ctx);
  },
};
