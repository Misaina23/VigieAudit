import tls from 'node:tls';
import type { RawScanFinding } from '@shared/types/audit';
import type { SafeCheckContext, SafeCheckModule } from './types';
import { buildFinding } from './types';

const WEAK_PROTOCOLS = ['TLSv1', 'TLSv1.1'];
const WEAK_CIPHER_KEYWORDS = ['RC4', 'DES', '3DES', 'MD5', 'SHA1', 'EXPORT', 'NULL', 'anon'];

interface TlsProbeResult {
  protocol?: string;
  cipher?: string;
  authorized?: boolean;
  authorizationError?: string;
  cert?: {
    subjectCN?: string | string[] | undefined;
    issuerOrg?: string | string[] | undefined;
    validFrom?: string;
    validTo?: string;
    subjectAltNames?: string[];
  };
  error?: string;
}

function tlsConnect(
  hostname: string,
  resolvedIp: string,
  port: number,
  timeoutMs = 8000,
  signal?: AbortSignal,
): Promise<TlsProbeResult> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve({ error: 'Exécution interrompue par arrêt d’urgence.' });
      return;
    }
    const isIpTarget = /^[0-9.]+$/.test(hostname) || hostname.includes(':');
    const socket = tls.connect(
      {
        host: resolvedIp,
        port,
        servername: isIpTarget ? undefined : hostname,
        checkServerIdentity: (_host, certificate) =>
          tls.checkServerIdentity(hostname, certificate),
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const hasCert = cert && Object.keys(cert).length > 0;
          resolve({
            protocol: socket.getProtocol() ?? undefined,
            cipher: socket.getCipher()?.name,
            authorized: socket.authorized,
            authorizationError: socket.authorized
              ? undefined
              : String(socket.authorizationError || 'Certificat non approuvé'),
            cert: hasCert
              ? {
                  subjectCN: cert.subject?.CN,
                  issuerOrg: cert.issuer?.O || cert.issuer?.CN,
                  validFrom: cert.valid_from,
                  validTo: cert.valid_to,
                  subjectAltNames: cert.subjectaltname
                    ? cert.subjectaltname
                        .split(',')
                        .map((s) => s.trim().replace(/^DNS:/, ''))
                        .slice(0, 12)
                    : undefined,
                }
              : undefined,
          });
        } catch (err) {
          resolve({
            error: err instanceof Error ? err.message : 'Erreur lors de la lecture du certificat TLS',
          });
        } finally {
          socket.end();
        }
      },
    );

    const onAbort = () => {
      socket.destroy();
      resolve({ error: 'Exécution interrompue par arrêt d’urgence.' });
    };
    signal?.addEventListener('abort', onAbort, { once: true });

    socket.on('timeout', () => {
      signal?.removeEventListener('abort', onAbort);
      socket.destroy();
      resolve({ error: 'Délai dépassé lors de la négociation TLS.' });
    });

    socket.on('error', (err) => {
      signal?.removeEventListener('abort', onAbort);
      resolve({ error: err.message });
    });
  });
}

function asString(value: string | string[] | undefined): string | undefined {
  if (value === undefined) return undefined;
  return Array.isArray(value) ? value[0] : value;
}

export async function tlsCheck(ctx: SafeCheckContext): Promise<RawScanFinding[]> {
  const findings: RawScanFinding[] = [];
  let index = 1;

  if (ctx.protocol !== 'https:') {
    findings.push(buildFinding({
      sourceTool: 'safe_checks',
      index: index++,
      title: 'Cible configurée en HTTP non chiffré',
      category: 'Transport & Chiffrement',
      rawSeverity: 'Élevé',
      portOrPath: 'TCP/80',
      evidence: `L'URL cible utilise ${ctx.protocol} sans chiffrement TLS par défaut.`,
      cveOrCwe: 'CWE-319',
    }));
    return findings;
  }

  try {
    const result = await tlsConnect(ctx.hostname, ctx.resolvedIp, ctx.port, 8000, ctx.signal);

    if (result.error) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Échec de la négociation TLS',
        category: 'Transport & Chiffrement',
        rawSeverity: 'Informatif',
        portOrPath: `TCP/${ctx.port}`,
        evidence: result.error,
      }));
      return findings;
    }

    if (result.protocol && WEAK_PROTOCOLS.includes(result.protocol)) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: `Protocole TLS obsolète négocié (${result.protocol})`,
        category: 'Configuration SSL/TLS',
        rawSeverity: 'Élevé',
        portOrPath: `TCP/${ctx.port}`,
        evidence: `Le serveur a négocié ${result.protocol} au lieu de TLS 1.2 / TLS 1.3.`,
        cveOrCwe: 'CWE-326',
      }));
    }

    if (result.cipher) {
      const cipher = result.cipher;
      const weakMatch = WEAK_CIPHER_KEYWORDS.some((kw) => cipher.toUpperCase().includes(kw));
      if (weakMatch) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: `Suite de chiffrement TLS potentiellement faible (${result.cipher})`,
          category: 'Configuration SSL/TLS',
          rawSeverity: 'Moyen',
          portOrPath: `TCP/${ctx.port}`,
          evidence: `Suite de chiffrement négociée : ${result.cipher}.`,
        }));
      }
    }

    if (!result.authorized) {
      findings.push(buildFinding({
        sourceTool: 'safe_checks',
        index: index++,
        title: 'Certificat TLS non approuvé par la chaîne de confiance',
        category: 'Configuration SSL/TLS',
        rawSeverity: 'Moyen',
        portOrPath: `TCP/${ctx.port}`,
        evidence: result.authorizationError || 'Le certificat n’est pas validé par une autorité de certification racine reconnue.',
        cveOrCwe: 'CWE-295',
      }));
    }

    if (result.cert) {
      const validTo = result.cert.validTo ? new Date(result.cert.validTo) : null;
      const daysRemaining = validTo
        ? Math.floor((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
        : undefined;

      if (daysRemaining !== undefined && daysRemaining < 0) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Certificat TLS expiré',
          category: 'Configuration SSL/TLS',
          rawSeverity: 'Élevé',
          portOrPath: `TCP/${ctx.port}`,
          evidence: `Le certificat a expiré le ${result.cert.validTo}.`,
          cveOrCwe: 'CWE-298',
        }));
      } else if (daysRemaining !== undefined && daysRemaining < 30) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Certificat TLS proche de la date d’expiration',
          category: 'Configuration SSL/TLS',
          rawSeverity: 'Moyen',
          portOrPath: `TCP/${ctx.port}`,
          evidence: `Expiration dans ${daysRemaining} jours (${result.cert.validTo}).`,
          cveOrCwe: 'CWE-298',
        }));
      }

      const sanList = result.cert.subjectAltNames;
      const subjectCN = asString(result.cert.subjectCN);
      const covered = sanList
        ? [...(subjectCN ? [subjectCN] : []), ...sanList].some(
            (s) => s === ctx.hostname || ctx.hostname.endsWith(`.${s}`),
          )
        : subjectCN === ctx.hostname;

      if (sanList && !covered) {
        findings.push(buildFinding({
          sourceTool: 'safe_checks',
          index: index++,
          title: 'Nom d’hôte non couvert par le certificat TLS',
          category: 'Configuration SSL/TLS',
          rawSeverity: 'Moyen',
          portOrPath: `TCP/${ctx.port}`,
          evidence: `Le certificat présente les SAN : ${sanList.join(', ')}. L’hôte cible ${ctx.hostname} n’est pas couvert.`,
        }));
      }
    }
  } catch (err) {
    findings.push(buildFinding({
      sourceTool: 'safe_checks',
      index: index++,
      title: 'Erreur lors de la vérification TLS',
      category: 'Transport & Chiffrement',
      rawSeverity: 'Informatif',
      portOrPath: `TCP/${ctx.port}`,
      evidence: err instanceof Error ? err.message : 'Erreur inconnue.',
    }));
  }

  return findings;
}

export const tlsChecksModule: SafeCheckModule = {
  id: 'tls_defensive',
  label: 'Vérifications TLS/SSL défensives (protocole, chiffrement, certificat)',
  run: async (ctx) => {
    return tlsCheck(ctx);
  },
};
