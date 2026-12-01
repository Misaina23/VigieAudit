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
} from '@shared/types/audit';
import { validateTargetScope } from './scopeValidator';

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
  method: 'GET' | 'OPTIONS' = 'GET',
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
        method,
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
  let htmlFindings: RawScanFinding[] = [];

  try {
    const response = await requestPinnedHttp(parsed, validatedIp);
    if (
      response.headers.get('content-type')?.toLowerCase().includes('text/html') ||
      /<(?:html|form|input|script|iframe|img|link)\b/i.test(response.body)
    ) {
      htmlFindings = inspectHtmlResponse(response.body, parsed);
    }
    let optionsStatusCode: number | undefined;
    let advertisedMethods: string[] = [];
    let optionsError: string | undefined;
    try {
      const optionsResponse = await requestPinnedHttp(parsed, validatedIp, 'OPTIONS');
      optionsStatusCode = optionsResponse.statusCode;
      advertisedMethods = parseAdvertisedMethods(optionsResponse.headers.get('allow'));
    } catch (error) {
      optionsError = error instanceof Error ? error.message : 'Échec de la vérification OPTIONS.';
    }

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
      optionsStatusCode,
      advertisedMethods,
      optionsError,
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

  const findings = [...extractPassiveFindings(result, parsed), ...htmlFindings];
  return { result, findings };
}

export function extractPassiveFindings(recon: PassiveReconResult, parsed: URL): RawScanFinding[] {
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
    const riskyMethods = (recon.http.advertisedMethods ?? []).filter((method) =>
      ['TRACE', 'PUT', 'DELETE', 'CONNECT'].includes(method),
    );
    if (riskyMethods.length > 0) {
      findings.push({
        id: nextId(),
        sourceTool: 'passive_recon',
        title: 'Méthodes HTTP sensibles annoncées par OPTIONS',
        category: 'Configuration HTTP',
        rawSeverity: 'Low',
        portOrPath: parsed.pathname || '/',
        evidence: `La réponse OPTIONS annonce ${riskyMethods.join(', ')}. Cette vérification observe uniquement l’en-tête Allow ; aucune de ces méthodes n’a été appelée et leur disponibilité effective n’est pas confirmée.`,
        cveOrCwe: 'CWE-16',
      });
    }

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

export function parseAdvertisedMethods(value: string | null): string[] {
  if (!value) return [];
  return [...new Set(
    value
      .split(',')
      .map((method) => method.trim().toUpperCase())
      .filter((method) => /^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,19}$/.test(method)),
  )].slice(0, 20);
}

function getHtmlAttribute(tag: string, name: string): string | undefined {
  const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = tag.match(new RegExp(`\\b${escapedName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  const rawValue = match?.[1] ?? match?.[2] ?? match?.[3];
  return rawValue
    ?.replace(/&amp;/gi, '&')
    .replace(/&#x([0-9a-f]+);/gi, (_entity, code: string) => String.fromCodePoint(Number.parseInt(code, 16)))
    .replace(/&#(\d+);/g, (_entity, code: string) => String.fromCodePoint(Number.parseInt(code, 10)));
}

function resolveHttpUrl(value: string | undefined, pageUrl: URL): URL | undefined {
  if (!value) return undefined;
  try {
    const url = new URL(value, pageUrl);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url : undefined;
  } catch {
    return undefined;
  }
}

export function inspectHtmlResponse(html: string, pageUrl: URL): RawScanFinding[] {
  if (!/<(?:html|form|input|script|iframe|img|link)\b/i.test(html)) return [];

  const findings: RawScanFinding[] = [];
  const forms = [...html.matchAll(/<form\b[^>]*>[\s\S]*?(?:<\/form\s*>|$)/gi)];
  let insecurePasswordForms = 0;
  let passwordGetForms = 0;
  const insecurePasswordContext = new Set<string>();
  let externalFormDestinations: string[] = [];

  for (const [formHtml] of forms) {
    if (!/<input\b(?=[^>]*\btype\s*=\s*(?:"password"|'password'|password(?:\s|\/?>)))[^>]*>/i.test(formHtml)) {
      continue;
    }

    const formTag = formHtml.match(/<form\b[^>]*>/i)?.[0] ?? '';
    const action = getHtmlAttribute(formTag, 'action');
    const actionUrl = resolveHttpUrl(action, pageUrl);
    const method = getHtmlAttribute(formTag, 'method')?.trim().toLowerCase() || 'get';
    if (method === 'get') passwordGetForms += 1;
    if (pageUrl.protocol === 'http:' || actionUrl?.protocol === 'http:') {
      insecurePasswordForms += 1;
      if (pageUrl.protocol === 'http:') insecurePasswordContext.add(`page servie en HTTP: ${pageUrl.href}`);
      if (actionUrl?.protocol === 'http:') insecurePasswordContext.add(`destination HTTP: ${actionUrl.href}`);
    }

    if (actionUrl && actionUrl.origin !== pageUrl.origin) {
      externalFormDestinations.push(actionUrl.origin);
    }
  }

  if (passwordGetForms > 0) {
    findings.push({
      id: 'PASSIVE-HTML-PASSWORD-GET',
      sourceTool: 'passive_recon',
      title: 'Formulaire de mot de passe configuré avec la méthode GET',
      category: 'Configuration de formulaire',
      rawSeverity: 'Medium',
      portOrPath: pageUrl.pathname || '/',
      evidence: `${passwordGetForms} formulaire(s) contenant un champ de mot de passe utilisent GET ou omettent l’attribut method (GET par défaut). Le navigateur peut alors placer les champs dans l’URL. Aucun formulaire n’a été soumis et aucune valeur n’a été lue.`,
      cveOrCwe: 'CWE-598',
      remediationAdvice: 'Définir explicitement method="post" pour les formulaires de connexion et ne jamais transmettre de secrets dans l’URL.',
    });
  }

  if (insecurePasswordForms > 0) {
    findings.push({
      id: 'PASSIVE-HTML-PASSWORD-HTTP',
      sourceTool: 'passive_recon',
      title: 'Formulaire de mot de passe observé sans transport HTTPS',
      category: 'Configuration de formulaire',
      rawSeverity: 'High',
      portOrPath: pageUrl.pathname || '/',
      evidence: `${insecurePasswordForms} formulaire(s) contenant un champ de mot de passe sont associés à un contexte HTTP : ${[...insecurePasswordContext].slice(0, 5).join(', ')}. Aucun formulaire n’a été soumis et aucune valeur n’a été lue.`,
      cveOrCwe: 'CWE-319',
    });
  }

  const uniqueExternalFormDestinations = [...new Set(externalFormDestinations)].slice(0, 10);
  if (uniqueExternalFormDestinations.length > 0) {
    findings.push({
      id: 'PASSIVE-HTML-EXTERNAL-FORM',
      sourceTool: 'passive_recon',
      title: 'Formulaire observé avec une destination sur un autre domaine',
      category: 'Configuration de formulaire',
      rawSeverity: 'Low',
      portOrPath: pageUrl.pathname || '/',
      evidence: `La page déclare un ou plusieurs formulaires contenant un champ de mot de passe dont la destination est externe : ${uniqueExternalFormDestinations.join(', ')}. Cela peut être attendu (par exemple un fournisseur d’identité) ; validez le besoin et le propriétaire de la destination. Aucun formulaire n’a été soumis.`,
      cveOrCwe: 'CWE-668',
    });
  }

  const insecureResources = new Set<string>();
  const resourceTags = [...html.matchAll(/<(?:script|iframe|img|link|source|video|audio)\b[^>]*>/gi)];
  for (const [tag] of resourceTags) {
    const attribute = /^<link\b/i.test(tag) ? 'href' : 'src';
    const resourceUrl = resolveHttpUrl(getHtmlAttribute(tag, attribute), pageUrl);
    if (pageUrl.protocol === 'https:' && resourceUrl?.protocol === 'http:') {
      insecureResources.add(`${tag.match(/^<([a-z]+)/i)?.[1]?.toLowerCase() ?? 'resource'}: ${resourceUrl.href}`);
    }
  }

  if (insecureResources.size > 0) {
    findings.push({
      id: 'PASSIVE-HTML-MIXED-CONTENT',
      sourceTool: 'passive_recon',
      title: 'Ressource HTTP référencée dans une page HTTPS',
      category: 'Transport & Contenu Web',
      rawSeverity: 'Medium',
      portOrPath: pageUrl.pathname || '/',
      evidence: `Références HTTP observées dans le HTML (sans requête vers ces ressources) : ${[...insecureResources].slice(0, 10).join('; ')}.`,
      cveOrCwe: 'CWE-319',
    });
  }

  const externalScriptsWithoutIntegrity = new Set<string>();
  for (const [tag] of html.matchAll(/<script\b[^>]*>/gi)) {
    const scriptUrl = resolveHttpUrl(getHtmlAttribute(tag, 'src'), pageUrl);
    if (
      scriptUrl &&
      scriptUrl.origin !== pageUrl.origin &&
      !getHtmlAttribute(tag, 'integrity')
    ) {
      externalScriptsWithoutIntegrity.add(scriptUrl.origin);
    }
  }

  if (externalScriptsWithoutIntegrity.size > 0) {
    findings.push({
      id: 'PASSIVE-HTML-EXTERNAL-SCRIPT',
      sourceTool: 'passive_recon',
      title: 'Script tiers sans attribut d’intégrité observé',
      category: 'Dépendances Web',
      rawSeverity: 'Info',
      portOrPath: pageUrl.pathname || '/',
      evidence: `La page référence des scripts tiers sans attribut integrity : ${[...externalScriptsWithoutIntegrity].slice(0, 10).join(', ')}. Vérifiez la politique de dépendances ; ce constat seul ne prouve pas qu’un script est compromis.`,
      cveOrCwe: 'CWE-829',
    });
  }

  const sourceMapReferences = [...html.matchAll(/\/\/[#@]\s*sourceMappingURL=([^\s*]+)/g)]
    .map((match) => match[1])
    .filter(Boolean);
  if (sourceMapReferences.length > 0) {
    findings.push({
      id: 'PASSIVE-HTML-SOURCE-MAP',
      sourceTool: 'passive_recon',
      title: 'Référence à une source map observée dans le HTML',
      category: 'Divulgation potentielle d’information',
      rawSeverity: 'Info',
      portOrPath: pageUrl.pathname || '/',
      evidence: `Références sourceMappingURL visibles dans la réponse HTML : ${[...new Set(sourceMapReferences)].slice(0, 5).join(', ')}. Aucun fichier source map n’a été demandé ; sa disponibilité et son contenu ne sont pas vérifiés.`,
      cveOrCwe: 'CWE-540',
    });
  }

  return findings;
}
