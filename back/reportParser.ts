import type { RawScanFinding } from '../shared/types/audit.ts';

export function parseRawToolOutput(
  rawText: string,
  declaredTool?: RawScanFinding['sourceTool'],
): RawScanFinding[] {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('Le contenu brut fourni est vide.');
  }

  // Attempt JSON parsing (OWASP ZAP JSON, Nikto JSON, testssl.sh JSON, or generic findings array)
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('JSON invalide : impossible d’analyser la sortie brute.');
    }

    // OWASP ZAP standard JSON format: { site: [{ alerts: [...] }] }
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'site' in parsed &&
      Array.isArray((parsed as { site: unknown[] }).site)
    ) {
      const results: RawScanFinding[] = [];
      let idx = 1;
      for (const site of (parsed as { site: Array<{ alerts?: Array<Record<string, unknown>> }> }).site) {
        for (const alert of site.alerts ?? []) {
          results.push({
            id: `ZAP-${String(idx++).padStart(3, '0')}`,
            sourceTool: 'owasp_zap',
            title: String(alert.name || alert.alert || 'Alerte OWASP ZAP'),
            category: 'Vulnérabilité Web (OWASP ZAP)',
            rawSeverity: String(alert.riskdesc || alert.riskcode || 'Medium'),
            portOrPath: String(
              (Array.isArray(alert.instances) && alert.instances[0] && (alert.instances[0] as Record<string, unknown>).uri) ||
                '/',
            ),
            evidence: String(alert.desc || alert.solution || 'Détecté par OWASP ZAP').replace(/<[^>]+>/g, ''),
            cveOrCwe: alert.cweid ? `CWE-${alert.cweid}` : undefined,
          });
        }
      }
      if (results.length > 0) return results;
    }

    // Nikto JSON format: { vulnerabilities: [...] } or array
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'vulnerabilities' in parsed &&
      Array.isArray((parsed as { vulnerabilities: unknown[] }).vulnerabilities)
    ) {
      const vulns = (parsed as { vulnerabilities: Array<Record<string, unknown>> }).vulnerabilities;
      return vulns.map((v, i) => ({
        id: `NIKTO-${String(i + 1).padStart(3, '0')}`,
        sourceTool: 'nikto',
        title: String(v.msg || v.description || `Observation Nikto #${i + 1}`),
        category: 'Configuration Serveur Web (Nikto)',
        rawSeverity: String(v.severity || 'Medium'),
        portOrPath: String(v.url || v.uri || '/'),
        evidence: String(v.msg || v.references || 'Observation serveur web Nikto'),
        cveOrCwe: v.OSVDB ? `OSVDB-${v.OSVDB}` : undefined,
      }));
    }

    // testssl.sh JSON array: [{ id, severity, finding, cve, cwe }]
    if (Array.isArray(parsed)) {
      return parsed.slice(0, 60).map((item, i) => {
        const rec = (typeof item === 'object' && item !== null ? item : {}) as Record<string, unknown>;
        return {
          id: String(rec.id || `${(declaredTool || 'RAW').toUpperCase()}-${String(i + 1).padStart(3, '0')}`),
          sourceTool:
            declaredTool ||
            (rec.finding ? 'testssl' : 'owasp_zap'),
          title: String(rec.title || rec.name || rec.id || `Résultat brut #${i + 1}`),
          category: String(rec.category || (rec.finding ? 'Audit SSL/TLS' : 'Import brut')),
          rawSeverity: String(rec.rawSeverity || rec.severity || 'INFO'),
          portOrPath: String(rec.portOrPath || rec.port || rec.uri || '/'),
          evidence: String(rec.evidence || rec.finding || rec.description || JSON.stringify(rec)),
          cveOrCwe: rec.cve || rec.cwe || rec.cveOrCwe ? String(rec.cve || rec.cwe || rec.cveOrCwe) : undefined,
        };
      });
    }
  }

  // Attempt Nmap XML extraction
  if (trimmed.includes('<nmaprun') || trimmed.includes('<port ')) {
    const results: RawScanFinding[] = [];
    const portRegex = /<port\s+protocol="([^"]+)"\s+portid="(\d+)"[^>]*>[\s\S]*?<state\s+state="([^"]+)"[^>]*\/>(?:[\s\S]*?<service\s+name="([^"]+)"(?:\s+product="([^"]*)")?(?:\s+version="([^"]*)")?)?/gi;
    let match: RegExpExecArray | null;
    let idx = 1;
    while ((match = portRegex.exec(trimmed)) !== null) {
      const [, proto, portId, state, svcName, product, version] = match;
      if (state === 'open') {
        const svcDesc = [svcName, product, version].filter(Boolean).join(' ');
        results.push({
          id: `NMAP-${String(idx++).padStart(3, '0')}`,
          sourceTool: 'nmap',
          title: `Port ouvert ${portId}/${proto} (${svcName || 'inconnu'})`,
          category: 'Surface Réseau & Ports (Nmap)',
          rawSeverity: portId === '22' || portId === '3306' || portId === '6379' ? 'Medium' : 'Info',
          portOrPath: `${proto.toUpperCase()}/${portId}`,
          evidence: `État: ${state} · Service détecté: ${svcDesc || 'non identifié'}`,
        });
      }
    }
    if (results.length > 0) return results;
  }

  throw new Error(
    'Format non reconnu. Formats supportés : JSON OWASP ZAP, JSON Nikto, JSON testssl.sh, XML Nmap ou tableau JSON normalisé.',
  );
}
