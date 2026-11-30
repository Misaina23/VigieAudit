import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { IncomingHttpHeaders } from 'node:http';
import type {
  PassiveReconResult,
  RawScanFinding,
  SecurityHeaderAssessment,
} from '../shared/types/audit.ts';
import { validateTargetScope } from './scopeValidator.ts';

const SECURITY_HEADERS_TO_CHECK = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
] as const;

function toWebHeaders(rawHeaders: IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(rawHeaders)) {
    if (typeof value === 'string') {
      headers.set(name, value);
    } else if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item);
    }
  }
  return headers;
}

export async function requestPinnedHttp(
  target: URL,
  validatedIp: string,
): Promise<{ statusCode: number | undefined; headers: Headers; body: string }> {
  const targetHostname = target.hostname.replace(/^\[|\]$/g, '');
  const transport = target.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const request = transport.request(
      {
        protocol: target.protocol,
        hostname: validatedIp,
        port: target.port || undefined,
        path: `${target.pathname}${target.search}`,
        method: 'GET',
        headers: {
          Host: target.host,
          'User-Agent': 'VigieAudit-PassiveRecon/1.0 (+authorized-security-audit)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
        },
        ...(target.protocol === 'https:' && !net.isIP(targetHostname)
          ? {
              servername: targetHostname,
              checkServerIdentity: (_hostname: string, certificate: tls.PeerCertificate) =>
                tls.checkServerIdentity(targetHostname, certificate),
            }
          : {}),
        timeout: 6500,
      },
      (response) => {
        let body = '';
        response.setEncoding('utf8');
        response.on('data', (chunk: string) => {
          if (body.length < 24000) body += chunk.slice(0, 24000 - body.length);
        });
        response.on('end', () => {
          if (timer) clearTimeout(timer);
          resolve({
            statusCode: response.statusCode,
            headers: toWebHeaders(response.headers),
            body,
          });
        });
        response.on('error', (error) => {
          if (timer) clearTimeout(timer);
          reject(error);
        });
      },
    );

    timer = setTimeout(
      () => request.destroy(new Error('Délai dépassé lors de la requête HTTP.')),
      6500,
    );
    request.on('error', (error) => {
      if (timer) clearTimeout(timer);
      reject(error);
    });
    request.end();
  });
}

async function inspectTlsCertificate(
  hostname: string,
  validatedIp: string,
  port = 443,
): Promise<PassiveReconResult['tls']> {
  const normalizedHostname = hostname.replace(/^\[|\]$/g, '');
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: validatedIp,
        port,
        servername: net.isIP(normalizedHostname) ? undefined : normalizedHostname,
        checkServerIdentity: (_host, certificate) =>
          tls.checkServerIdentity(normalizedHostname, certificate),
        rejectUnauthorized: false,
        timeout: 5000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() ?? undefined;
          const cipherInfo = socket.getCipher();
          const authorized = socket.authorized;

          if (!cert || Object.keys(cert).length === 0) {
            socket.end();
            resolve({ valid: false, error: 'Aucun certificat TLS présenté par le serveur.' });
            return;
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validToDate
            ? Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : undefined;

          const sanList = cert.subjectaltname
            ? cert.subjectaltname
                .split(',')
                .map((s) => s.trim().replace(/^DNS:/, ''))
                .slice(0, 12)
            : undefined;

          const toSingleString = (v: string | string[] | undefined): string | undefined =>
            Array.isArray(v) ? v[0] : v;

          socket.end();
          resolve({
            valid: authorized && (daysRemaining === undefined || daysRemaining > 0),
            protocol,
            cipher: cipherInfo?.name,
            subjectCN: toSingleString(cert.subject?.CN),
            issuerOrg: toSingleString(cert.issuer?.O) || toSingleString(cert.issuer?.CN),
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            subjectAltNames: sanList,
            error: authorized ? undefined : String(socket.authorizationError || 'Certificat non approuvé'),
          });
        } catch (err) {
          socket.end();
          resolve({
            valid: false,
            error: err instanceof Error ? err.message : 'Erreur lors de la lecture du certificat TLS',
          });
        }
      },
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, error: 'Délai dépassé lors de la négociation TLS (port 443).' });
    });

    socket.on('error', (err) => {
      resolve({ valid: false, error: err.message });
    });
  });
}

function detectTechnologiesFromResponse(
  headers: Headers,
  htmlSnippet: string,
): Array<{ name: string; category: string; evidence: string }> {
  const detected: Array<{ name: string; category: string; evidence: string }> = [];
  const server = headers.get('server');
  const poweredBy = headers.get('x-powered-by');
  const cfRay = headers.get('cf-ray');
  const via = headers.get('via');

  if (server) {
    detected.push({ name: server, category: 'Serveur Web / Proxy', evidence: `En-tête Server: ${server}` });
  }
  if (poweredBy) {
    detected.push({ name: poweredBy, category: 'Runtime / Framework', evidence: `En-tête X-Powered-By: ${poweredBy}` });
  }
  if (cfRay) {
    detected.push({ name: 'Cloudflare', category: 'CDN / WAF', evidence: 'En-tête cf-ray présent' });
  }
  if (via) {
    detected.push({ name: via, category: 'Passerelle / Proxy', evidence: `En-tête Via: ${via}` });
  }

  const generatorMatch = htmlSnippet.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  if (generatorMatch?.[1]) {
    detected.push({
      name: generatorMatch[1],
      category: 'CMS / Générateur',
      evidence: `Balise meta generator: ${generatorMatch[1]}`,
    });
  }
  if (htmlSnippet.includes('/_next/static') || htmlSnippet.includes('__NEXT_DATA__')) {
    detected.push({ name: 'Next.js', category: 'Framework Frontend', evidence: 'Marqueur HTML /_next/static' });
  }
  if (htmlSnippet.includes('wp-content/') || htmlSnippet.includes('wp-includes/')) {
    detected.push({ name: 'WordPress', category: 'CMS', evidence: 'Chemins passifs wp-content/' });
  }

  return detected;
}

function parseSetCookieHeaders(headers: Headers): Array<{
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite?: string;
}> {
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const rawCookies = typeof getSetCookie === 'function' ? getSetCookie.call(headers) : [];
  if (rawCookies.length === 0) {
    const single = headers.get('set-cookie');
    if (single) rawCookies.push(single);
  }

  return rawCookies.slice(0, 10).map((cookieStr) => {
    const segments = cookieStr.split(';').map((s) => s.trim());
    const name = segments[0]?.split('=')[0] || 'cookie';
    const lower = segments.map((s) => s.toLowerCase());
    const sameSiteSeg = segments.find((s) => s.toLowerCase().startsWith('samesite='));
    return {
      name,
      httpOnly: lower.includes('httponly'),
      secure: lower.includes('secure'),
      sameSite: sameSiteSeg ? sameSiteSeg.split('=')[1] : undefined,
    };
  });
}

export async function runPassiveRecon(
  targetUrl: string,
  authorizedDomains: string[],
  exclusions: string[],
): Promise<{ result: PassiveReconResult; findings: RawScanFinding[] }> {
  const scopeCheck = await validateTargetScope(targetUrl, authorizedDomains, exclusions);
  if (!scopeCheck.valid) {
    throw new Error(scopeCheck.reason);
  }

  const parsed = new URL(targetUrl);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  const validatedIp = scopeCheck.resolvedIps[0];

  const [aRecs, aaaaRecs, mxRecs, txtRecs, nsRecs, cnameRecs] = await Promise.all([
    dns.resolve4(hostname).catch(() => [] as string[]),
    dns.resolve6(hostname).catch(() => [] as string[]),
    dns
      .resolveMx(hostname)
      .then((list) => list.map((m) => `${m.exchange} (prio ${m.priority})`))
      .catch(() => [] as string[]),
    dns
      .resolveTxt(hostname)
      .then((list) => list.map((chunks) => chunks.join('')))
      .catch(() => [] as string[]),
    dns.resolveNs(hostname).catch(() => [] as string[]),
    dns.resolveCname(hostname).catch(() => [] as string[]),
  ]);

  const tlsResult =
    parsed.protocol === 'https:'
      ? await inspectTlsCertificate(hostname, validatedIp, parsed.port ? Number(parsed.port) : 443)
      : { valid: false, error: 'Cible configurée en HTTP non chiffré (aucun audit TLS).' };

  let httpResult: PassiveReconResult['http'] = {
    securityHeaders: {},
    cookiesSummary: [],
    detectedTechnologies: [],
  };

  try {
    const response = await requestPinnedHttp(parsed, validatedIp);
    const bodyText = response.body;
    const secHeaders: Record<string, SecurityHeaderAssessment> = {};
    for (const hName of SECURITY_HEADERS_TO_CHECK) {
      const val = response.headers.get(hName);
      if (!val) {
        secHeaders[hName] = { present: false, assessment: 'missing' };
      } else {
        const isWeak =
          (hName === 'content-security-policy' && val.includes('unsafe-inline')) ||
          (hName === 'strict-transport-security' && !val.includes('max-age='));
        secHeaders[hName] = {
          present: true,
          value: val,
          assessment: isWeak ? 'warning' : 'ok',
        };
      }
    }

    httpResult = {
      statusCode: response.statusCode,
      finalUrl: response.headers.get('location') || parsed.toString(),
      serverHeader: response.headers.get('server') ?? undefined,
      securityHeaders: secHeaders,
      cookiesSummary: parseSetCookieHeaders(response.headers),
      detectedTechnologies: detectTechnologiesFromResponse(response.headers, bodyText),
    };
  } catch (err) {
    const secHeaders: Record<string, SecurityHeaderAssessment> = {};
    for (const hName of SECURITY_HEADERS_TO_CHECK) {
      secHeaders[hName] = { present: false, assessment: 'missing' };
    }
    httpResult = {
      securityHeaders: secHeaders,
      cookiesSummary: [],
      detectedTechnologies: [],
      error: err instanceof Error ? err.message : 'Échec de la requête HTTP passive',
    };
  }

  const result: PassiveReconResult = {
    executedAt: new Date().toISOString(),
    targetHost: hostname,
    resolvedIps: [...aRecs, ...aaaaRecs],
    dnsRecords: {
      A: aRecs,
      AAAA: aaaaRecs,
      MX: mxRecs,
      TXT: txtRecs,
      NS: nsRecs,
      CNAME: cnameRecs,
    },
    tls: tlsResult,
    http: httpResult,
  };

  const findings = extractPassiveFindings(result, parsed);
  return { result, findings };
}

function extractPassiveFindings(recon: PassiveReconResult, parsed: URL): RawScanFinding[] {
  const findings: RawScanFinding[] = [];
  let idx = 1;
  const nextId = () => `PASSIVE-${String(idx++).padStart(3, '0')}`;

  if (parsed.protocol === 'http:') {
    findings.push({
      id: nextId(),
      sourceTool: 'passive_recon',
      title: 'Transport HTTP non chiffré configuré comme cible principale',
      category: 'Transport & Chiffrement',
      rawSeverity: 'High',
      portOrPath: 'TCP/80',
      evidence: `L'URL cible utilise http:// (${parsed.origin}) sans chiffrement TLS par défaut.`,
      cveOrCwe: 'CWE-319',
    });
  } else if (!recon.tls.valid) {
    findings.push({
      id: nextId(),
      sourceTool: 'passive_recon',
      title: 'Anomalie ou expiration détectée sur le certificat TLS',
      category: 'Configuration SSL/TLS',
      rawSeverity: 'High',
      portOrPath: 'TCP/443',
      evidence: recon.tls.error || 'Le certificat TLS n’est pas validé par la chaîne de confiance standard.',
      cveOrCwe: 'CWE-295',
    });
  } else if (recon.tls.daysRemaining !== undefined && recon.tls.daysRemaining < 30) {
    findings.push({
      id: nextId(),
      sourceTool: 'passive_recon',
      title: 'Certificat SSL/TLS proche de la date d’expiration',
      category: 'Configuration SSL/TLS',
      rawSeverity: 'Medium',
      portOrPath: 'TCP/443',
      evidence: `Expiration dans ${recon.tls.daysRemaining} jours (${recon.tls.validTo}).`,
      cveOrCwe: 'CWE-298',
    });
  }

  if (recon.tls.protocol && (recon.tls.protocol === 'TLSv1' || recon.tls.protocol === 'TLSv1.1')) {
    findings.push({
      id: nextId(),
      sourceTool: 'passive_recon',
      title: `Protocole TLS obsolète négocié (${recon.tls.protocol})`,
      category: 'Configuration SSL/TLS',
      rawSeverity: 'High',
      portOrPath: 'TCP/443',
      evidence: `Le serveur a négocié ${recon.tls.protocol} au lieu de TLS 1.2 / TLS 1.3.`,
      cveOrCwe: 'CWE-326',
    });
  }

  if (!recon.http.error) {
    const h = recon.http.securityHeaders;
    if (h['strict-transport-security']?.assessment === 'missing' && parsed.protocol === 'https:') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'En-tête Strict-Transport-Security (HSTS) manquant',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Medium',
        portOrPath: parsed.pathname || '/',
        evidence: 'En-tête Strict-Transport-Security absent de la réponse HTTP.',
        cveOrCwe: 'CWE-523',
      });
    }
    if (h['content-security-policy']?.assessment === 'missing') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'En-tête Content-Security-Policy (CSP) absent',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Medium',
        portOrPath: parsed.pathname || '/',
        evidence: 'Aucune politique CSP déclarée pour restreindre l’exécution de scripts et ressources.',
        cveOrCwe: 'CWE-693',
      });
    } else if (h['content-security-policy']?.assessment === 'warning') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'Politique Content-Security-Policy permissive (unsafe-inline)',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Low',
        portOrPath: parsed.pathname || '/',
        evidence: `CSP détectée : ${h['content-security-policy'].value}`,
        cveOrCwe: 'CWE-693',
      });
    }
    if (h['x-frame-options']?.assessment === 'missing') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'Protection anti-clickjacking X-Frame-Options absente',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Low',
        portOrPath: parsed.pathname || '/',
        evidence: 'En-tête X-Frame-Options non présent dans la réponse HTTP.',
        cveOrCwe: 'CWE-1021',
      });
    }
    if (h['x-content-type-options']?.assessment === 'missing') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'En-tête X-Content-Type-Options (nosniff) manquant',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Low',
        portOrPath: parsed.pathname || '/',
        evidence: 'En-tête X-Content-Type-Options absent.',
        cveOrCwe: 'CWE-16',
      });
    }

    for (const tech of recon.http.detectedTechnologies) {
      if (tech.evidence.includes('X-Powered-By') || tech.evidence.includes('Server:')) {
        findings.push({
          id: nextId(),
          sourceTool: 'passive_recon',
          title: `Divulgation de bannière technique (${tech.name})`,
          category: 'Fuite d’information',
          rawSeverity: 'Info',
          portOrPath: parsed.pathname || '/',
          evidence: tech.evidence,
          cveOrCwe: 'CWE-200',
        });
      }
    }

    for (const c of recon.http.cookiesSummary) {
      if (!c.httpOnly || !c.secure) {
        findings.push({
          id: nextId(),
          sourceTool: 'passive_recon',
          title: `Drapeaux de sécurité incomplets sur le cookie "${c.name}"`,
          category: 'Gestion de session',
          rawSeverity: 'Medium',
          portOrPath: parsed.pathname || '/',
          evidence: `Cookie ${c.name} : HttpOnly=${c.httpOnly}, Secure=${c.secure}, SameSite=${c.sameSite ?? 'non défini'}`,
          cveOrCwe: 'CWE-614',
        });
      }
      if (!c.sameSite) {
        findings.push({
          id: nextId(),
          sourceTool: 'passive_recon',
          title: `Cookie "${c.name}" sans attribut SameSite`,
          category: 'Gestion de session',
          rawSeverity: 'Low',
          portOrPath: parsed.pathname || '/',
          evidence: `Cookie ${c.name} : SameSite non défini (risque CSRF par navigation inter-sites).`,
          cveOrCwe: 'CWE-614',
        });
      }
    }

    if (h['referrer-policy']?.assessment === 'missing') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'En-tête Referrer-Policy manquant',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Low',
        portOrPath: parsed.pathname || '/',
        evidence: 'Aucune politique Referrer-Policy déclarée (fuite potentielle de l\'URL complète vers des tiers).',
        cveOrCwe: 'CWE-668',
      });
    }

    if (h['permissions-policy']?.assessment === 'missing') {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'En-tête Permissions-Policy manquant',
        category: 'En-têtes de sécurité HTTP',
        rawSeverity: 'Low',
        portOrPath: parsed.pathname || '/',
        evidence: 'Aucune politique Permissions-Policy déclarée (contrôle des fonctionnalités navigateur non restreint).',
        cveOrCwe: 'CWE-668',
      });
    }
  }

  const hasSpf = recon.dnsRecords.TXT.some((t) => t.toLowerCase().includes('v=spf1'));
  if (recon.dnsRecords.MX.length > 0 && !hasSpf) {
    findings.push({
      id: nextId(),
      sourceTool: 'passive_recon',
      title: 'Enregistrement DNS SPF manquant pour un domaine disposant de MX',
      category: 'Hygiène DNS',
      rawSeverity: 'Low',
      portOrPath: 'DNS/TXT',
      evidence: `Serveurs MX présents (${recon.dnsRecords.MX.join(', ')}) sans politique v=spf1 détectée.`,
      cveOrCwe: 'CWE-290',
    });
  }

  return findings;
}
