import type { RawScanFinding } from '@shared/types/audit';

const MAX_IMPORTED_FINDINGS = 500;
const MAX_FIELD_LENGTH = 4_000;
const IMPORTABLE_TOOLS = ['nmap', 'owasp_zap', 'nikto', 'testssl', 'sarif', 'nuclei', 'burp'] as const;
type ImportableTool = (typeof IMPORTABLE_TOOLS)[number];

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function asText(value: unknown, fallback = ''): string {
  if (typeof value !== 'string' && typeof value !== 'number') return fallback;
  return String(value)
    .replace(/\u0000/g, '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_FIELD_LENGTH);
}

function asList(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function uniqueStrings(values: unknown[], limit = 30): string[] {
  const flattened = values.flatMap((value) => Array.isArray(value) ? value : [value]);
  return [...new Set(flattened.map((value) => asText(value)).filter(Boolean))].slice(0, limit);
}

function validateTool(tool?: string): ImportableTool | undefined {
  if (!tool) return undefined;
  if ((IMPORTABLE_TOOLS as readonly string[]).includes(tool)) return tool as ImportableTool;
  throw new Error('Outil source invalide. Choisissez Nmap, OWASP ZAP, Nikto, testssl.sh, SARIF, Nuclei ou Burp Suite.');
}

function ensureFindingLimit(findings: RawScanFinding[]): RawScanFinding[] {
  if (findings.length > MAX_IMPORTED_FINDINGS) {
    throw new Error(`Le rapport contient plus de ${MAX_IMPORTED_FINDINGS} observations. Importez un rapport filtré ou scindez-le avant l’analyse.`);
  }
  if (findings.length === 0) {
    throw new Error('Le rapport ne contient aucune observation reconnue.');
  }
  return findings;
}

function parseZap(parsed: Record<string, unknown>): RawScanFinding[] {
  const findings: RawScanFinding[] = [];
  let index = 1;
  for (const site of asList(parsed.site)) {
    const siteRecord = asRecord(site);
    for (const value of asList(siteRecord?.alerts)) {
      const alert = asRecord(value);
      if (!alert) continue;

      const instances = asList(alert.instances)
        .map(asRecord)
        .filter((instance): instance is Record<string, unknown> => instance !== undefined);
      const locations = uniqueStrings(instances.map((instance) => instance.uri));
      const cwe = asText(alert.cweid);
      const cveOrCwe = cwe && cwe !== '-1' ? (cwe.startsWith('CWE-') ? cwe : `CWE-${cwe}`) : undefined;

      findings.push({
        id: `ZAP-${String(index++).padStart(3, '0')}`,
        sourceTool: 'owasp_zap',
        title: asText(alert.name || alert.alert, 'Alerte OWASP ZAP'),
        category: asText(alert.category, 'Vulnérabilité Web (OWASP ZAP)'),
        rawSeverity: asText(alert.riskdesc || alert.riskcode, 'Non précisée'),
        portOrPath: locations[0] || '/',
        evidence: asText(alert.desc || alert.other || 'Aucun détail fourni par le rapport.'),
        confidence: asText(alert.confidence) || undefined,
        sourceRecommendation: asText(alert.solution) || undefined,
        references: uniqueStrings([alert.reference], 10),
        affectedLocations: locations,
        ...(cveOrCwe ? { cveOrCwe } : {}),
      });
    }
  }
  return findings;
}

function parseNikto(parsed: Record<string, unknown>): RawScanFinding[] {
  return asList(parsed.vulnerabilities).flatMap((value, index) => {
    const vulnerability = asRecord(value);
    if (!vulnerability) return [];
    const identifier = asText(vulnerability.OSVDB);
    const location = asText(vulnerability.url || vulnerability.uri, '/');
    return [{
      id: `NIKTO-${String(index + 1).padStart(3, '0')}`,
      sourceTool: 'nikto' as const,
      title: asText(vulnerability.msg || vulnerability.description, `Observation Nikto #${index + 1}`),
      category: 'Configuration Serveur Web (Nikto)',
      rawSeverity: asText(vulnerability.severity, 'Non précisée'),
      portOrPath: location,
      evidence: asText(vulnerability.msg || vulnerability.description || vulnerability.references, 'Aucun détail fourni par le rapport.'),
      sourceRecommendation: asText(vulnerability.solution) || undefined,
      references: uniqueStrings([vulnerability.references, identifier ? `OSVDB-${identifier}` : ''], 10),
      affectedLocations: location === '/' ? [] : [location],
      ...(identifier ? { cveOrCwe: `OSVDB-${identifier}` } : {}),
    }];
  });
}

function inferTool(record: Record<string, unknown>, declaredTool?: ImportableTool): ImportableTool {
  const supplied = validateTool(asText(record.sourceTool || record.tool));
  if (supplied) return supplied;
  if (declaredTool) return declaredTool;
  if (record.finding || record.id) return 'testssl';
  throw new Error('Outil source inconnu. Sélectionnez l’outil correspondant au rapport importé.');
}

function parseNormalizedArray(values: unknown[], declaredTool?: ImportableTool): RawScanFinding[] {
  return values.flatMap((value, index) => {
    const record = asRecord(value);
    if (!record) return [];
    const sourceTool = inferTool(record, declaredTool);
    const title = asText(record.title || record.name || record.finding || record.id);
    if (!title) return [];

    const location = asText(record.portOrPath || record.port || record.uri, '/');
    const cveOrCwe = asText(record.cveOrCwe || record.cve || record.cwe) || undefined;
    return [{
      id: asText(record.id) || `${sourceTool.toUpperCase()}-${String(index + 1).padStart(3, '0')}`,
      sourceTool,
      title,
      category: asText(record.category, sourceTool === 'testssl' ? 'Audit SSL/TLS' : 'Import brut'),
      rawSeverity: asText(record.rawSeverity || record.severity, 'Non précisée'),
      portOrPath: location,
      evidence: asText(record.evidence || record.finding || record.description || JSON.stringify(record)),
      confidence: asText(record.confidence) || undefined,
      sourceRecommendation: asText(record.sourceRecommendation || record.solution || record.recommendation) || undefined,
      references: uniqueStrings([record.references, record.reference]),
      affectedLocations: uniqueStrings(asList(record.affectedLocations).concat(location === '/' ? [] : [location])),
      ...(cveOrCwe ? { cveOrCwe } : {}),
    }];
  });
}

function decodeXml(value: string): string {
  return value
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function xmlAttribute(tag: string, name: string): string | undefined {
  const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = tag.match(new RegExp(`\\b${escapedName}="([^"]*)"`, 'i'));
  return match ? decodeXml(match[1]) : undefined;
}

function parseNmapXml(xml: string): RawScanFinding[] {
  const findings: RawScanFinding[] = [];
  const portRegex = /<port\b([^>]*)>([\s\S]*?)<\/port>/gi;
  let portMatch: RegExpExecArray | null;
  while ((portMatch = portRegex.exec(xml)) !== null) {
    const [, attributes, content] = portMatch;
    const stateTag = content.match(/<state\b[^>]*\/?>/i)?.[0];
    if (xmlAttribute(stateTag ?? '', 'state') !== 'open') continue;

    const protocol = xmlAttribute(`<port ${attributes}>`, 'protocol') || 'tcp';
    const portId = xmlAttribute(`<port ${attributes}>`, 'portid') || 'unknown';
    const serviceTag = content.match(/<service\b[^>]*\/?>/i)?.[0] || '';
    const service = [
      xmlAttribute(serviceTag, 'name'),
      xmlAttribute(serviceTag, 'product'),
      xmlAttribute(serviceTag, 'version'),
    ].filter(Boolean).join(' ');
    const index = findings.length + 1;

    findings.push({
      id: `NMAP-${String(index).padStart(3, '0')}`,
      sourceTool: 'nmap',
      title: `Port ouvert ${portId}/${protocol} (${xmlAttribute(serviceTag, 'name') || 'inconnu'})`,
      category: 'Surface Réseau & Ports (Nmap)',
      rawSeverity: ['22', '3306', '6379'].includes(portId) ? 'Medium' : 'Info',
      portOrPath: `${protocol.toUpperCase()}/${portId}`,
      evidence: `État: open · Service détecté: ${service || 'non identifié'}`,
    });
  }
  return findings;
}

function parseSarif(parsed: Record<string, unknown>): RawScanFinding[] {
  const findings: RawScanFinding[] = [];
  let index = 1;

  for (const runRaw of asList(parsed.runs)) {
    const run = asRecord(runRaw);
    if (!run) continue;

    const toolObj = asRecord(run.tool);
    const driver = asRecord(toolObj?.driver);
    const toolName = asText(driver?.name, 'SARIF');
    const ruleMap = new Map<string, Record<string, unknown>>();
    for (const ruleRaw of asList(driver?.rules)) {
      const rule = asRecord(ruleRaw);
      const id = asText(rule?.id);
      if (rule && id) ruleMap.set(id, rule);
    }

    for (const resultRaw of asList(run.results)) {
      const result = asRecord(resultRaw);
      if (!result) continue;

      const ruleId = asText(result.ruleId);
      const rule = ruleId ? ruleMap.get(ruleId) : undefined;
      const ruleProps = asRecord(rule?.properties);
      const resultProps = asRecord(result.properties);

      const level = asText(result.level || asRecord(rule?.defaultConfiguration)?.level, 'warning').toLowerCase();
      const rawSeverity =
        level === 'error'
          ? 'High'
          : level === 'warning'
            ? 'Medium'
            : level === 'note'
              ? 'Low'
              : 'Info';

      const msg = asRecord(result.message);
      const ruleShortDesc = asRecord(rule?.shortDescription);
      const ruleFullDesc = asRecord(rule?.fullDescription);
      const ruleHelp = asRecord(rule?.help);

      const locations = asList(result.locations)
        .map(asRecord)
        .map((loc) => {
          const phys = asRecord(loc?.physicalLocation);
          const artifact = asRecord(phys?.artifactLocation);
          const region = asRecord(phys?.region);
          const uri = asText(artifact?.uri);
          const line = asText(region?.startLine);
          if (!uri) return '';
          return line ? `${uri}:${line}` : uri;
        })
        .filter(Boolean);

      const tags = uniqueStrings([ruleProps?.tags, resultProps?.tags], 15);
      const cweOrCve = tags.find((t) => /^(CWE|CVE)-\d+/i.test(t))?.toUpperCase() ||
        (ruleId && /^(CWE|CVE)-\d+/i.test(ruleId) ? ruleId.toUpperCase() : undefined);

      findings.push({
        id: `SARIF-${String(index++).padStart(3, '0')}`,
        sourceTool: 'sarif',
        title: asText(ruleShortDesc?.text || rule?.name || ruleId || msg?.text, 'Observation SARIF'),
        category: `Analyse Statique / DAST (${toolName})`,
        rawSeverity,
        portOrPath: locations[0] || '/',
        evidence: asText(msg?.text || ruleFullDesc?.text, 'Aucun détail fourni par SARIF.'),
        sourceRecommendation: asText(ruleHelp?.text || ruleProps?.remediation) || undefined,
        references: uniqueStrings([rule?.helpUri, resultProps?.reference], 10),
        affectedLocations: locations,
        ...(cweOrCve ? { cveOrCwe: cweOrCve } : {}),
      });
    }
  }
  return findings;
}

function parseNucleiEntries(entries: unknown[]): RawScanFinding[] {
  const findings: RawScanFinding[] = [];
  let index = 1;

  for (const item of entries) {
    const rec = asRecord(item);
    if (!rec) continue;
    const info = asRecord(rec.info);
    if (!info && !rec['template-id']) continue;

    const classification = asRecord(info?.classification);
    const matchedAt = asText(rec['matched-at'] || rec.matched || rec.host || rec.url, '/');
    const rawCve = classification?.['cve-id'];
    const rawCwe = classification?.['cwe-id'];
    const cve = asText(Array.isArray(rawCve) ? rawCve[0] : rawCve);
    const cwe = asText(Array.isArray(rawCwe) ? rawCwe[0] : rawCwe);
    const cveOrCwe = cve || cwe || undefined;
    const extracted = uniqueStrings([rec['extracted-results']], 8);
    const evidenceParts = [
      asText(info?.description),
      extracted.length > 0 ? `Éléments extraits : ${extracted.join(', ')}` : '',
      rec['template-id'] ? `Template : ${asText(rec['template-id'])}` : '',
    ].filter(Boolean);

    findings.push({
      id: `NUCLEI-${String(index++).padStart(3, '0')}`,
      sourceTool: 'nuclei',
      title: asText(info?.name || rec['template-id'], 'Observation Nuclei'),
      category: asText(info?.tags ? (Array.isArray(info.tags) ? info.tags.slice(0, 2).join(', ') : info.tags) : 'Surface Web (Nuclei)'),
      rawSeverity: asText(info?.severity, 'info'),
      portOrPath: matchedAt,
      evidence: evidenceParts.join(' · ') || 'Observation détectée par Nuclei.',
      sourceRecommendation: asText(info?.remediation) || undefined,
      references: uniqueStrings([info?.reference], 10),
      affectedLocations: matchedAt === '/' ? [] : [matchedAt],
      ...(cveOrCwe ? { cveOrCwe: cveOrCwe.toUpperCase() } : {}),
    });
  }
  return findings;
}

function parseBurpXml(xml: string): RawScanFinding[] {
  const findings: RawScanFinding[] = [];
  const issueRegex = /<issue\b[^>]*>([\s\S]*?)<\/issue>/gi;
  let match: RegExpExecArray | null;

  const extractTag = (block: string, tagName: string): string => {
    const tagMatch = block.match(new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i'));
    if (!tagMatch) return '';
    const inner = tagMatch[1].replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/, '$1');
    return asText(decodeXml(inner));
  };

  while ((match = issueRegex.exec(xml)) !== null) {
    const block = match[1];
    const index = findings.length + 1;
    const name = extractTag(block, 'name') || `Alerte Burp #${index}`;
    const host = extractTag(block, 'host');
    const pathPart = extractTag(block, 'path') || '/';
    const location = host
      ? (host.startsWith('http') ? `${host.replace(/\/$/, '')}${pathPart.startsWith('/') ? pathPart : `/${pathPart}`}` : `${host}${pathPart}`)
      : pathPart;
    const severity = extractTag(block, 'severity') || 'Information';
    const confidence = extractTag(block, 'confidence') || undefined;
    const detail = extractTag(block, 'issueDetail') || extractTag(block, 'issueBackground');
    const remediation = extractTag(block, 'remediationDetail') || extractTag(block, 'remediationBackground');
    const classifications = extractTag(block, 'vulnerabilityClassifications');
    const cweMatch = classifications.match(/CWE-\d+/i)?.[0]?.toUpperCase();

    findings.push({
      id: `BURP-${String(index).padStart(3, '0')}`,
      sourceTool: 'burp',
      title: name,
      category: 'Analyse Applicative (Burp Suite)',
      rawSeverity: severity,
      portOrPath: location,
      evidence: detail || 'Aucun détail supplémentaire fourni dans l’export Burp XML.',
      confidence,
      sourceRecommendation: remediation || undefined,
      affectedLocations: location === '/' ? [] : [location],
      ...(cweMatch ? { cveOrCwe: cweMatch } : {}),
    });
  }
  return findings;
}

export function parseRawToolOutput(
  rawText: string,
  declaredTool?: RawScanFinding['sourceTool'],
): RawScanFinding[] {
  const trimmed = rawText.trim();
  if (!trimmed) throw new Error('Le contenu brut fourni est vide.');
  if (trimmed.length > 1_900_000) {
    throw new Error('Le rapport dépasse la limite d’import prise en charge (1,9 Mio).');
  }

  const tool = validateTool(declaredTool);

  // Support Nuclei JSONL (multiple JSON objects separated by newlines)
  if ((trimmed.startsWith('{') && trimmed.includes('\n{')) || tool === 'nuclei') {
    const lines = trimmed.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (lines.length > 1 && lines.every((line) => line.startsWith('{'))) {
      const parsedLines = lines.map((line) => {
        try {
          return JSON.parse(line) as unknown;
        } catch {
          return null;
        }
      }).filter(Boolean);
      const nucleiFindings = parseNucleiEntries(parsedLines);
      if (nucleiFindings.length > 0) {
        return ensureFindingLimit(nucleiFindings);
      }
    }
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('JSON invalide : impossible d’analyser la sortie brute.');
    }

    if (Array.isArray(parsed)) {
      const nucleiItems = parseNucleiEntries(parsed);
      if (nucleiItems.length > 0) return ensureFindingLimit(nucleiItems);
      return ensureFindingLimit(parseNormalizedArray(parsed, tool));
    }

    const record = asRecord(parsed);
    if (!record) throw new Error('Format JSON non reconnu.');
    if (Array.isArray(record.runs) && (tool === 'sarif' || record.$schema || record.version === '2.1.0')) {
      return ensureFindingLimit(parseSarif(record));
    }
    if (record['template-id'] || record.info) {
      return ensureFindingLimit(parseNucleiEntries([record]));
    }
    if (Array.isArray(record.site)) return ensureFindingLimit(parseZap(record));
    if (Array.isArray(record.vulnerabilities)) return ensureFindingLimit(parseNikto(record));
    if (Array.isArray(record.findings) || Array.isArray(record.results)) {
      return ensureFindingLimit(parseNormalizedArray(
        asList(record.findings).length > 0 ? asList(record.findings) : asList(record.results),
        tool,
      ));
    }
  }

  if (trimmed.includes('<issues') || /<issue\b/.test(trimmed)) {
    return ensureFindingLimit(parseBurpXml(trimmed));
  }

  if (trimmed.includes('<nmaprun') || /<port\b/.test(trimmed)) {
    return ensureFindingLimit(parseNmapXml(trimmed));
  }

  throw new Error(
    'Format non reconnu. Formats pris en charge : SARIF, Nuclei JSON/JSONL, Burp Suite XML, OWASP ZAP JSON, Nikto JSON, testssl.sh JSON, Nmap XML.',
  );
}

function normalizeKey(value: string | undefined): string {
  return (value ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function findingKey(finding: RawScanFinding): string {
  return [
    finding.sourceTool,
    normalizeKey(finding.category),
    normalizeKey(finding.cveOrCwe || finding.title),
  ].join('|');
}

function uniqueText(values: Array<string | undefined>, limit: number): string[] {
  return [...new Set(values.map((value) => value?.trim()).filter((value): value is string => Boolean(value)))].slice(0, limit);
}

function severityRank(value: string): number {
  const severity = normalizeKey(value);
  if (severity.includes('critical') || severity.includes('critique')) return 5;
  if (severity.includes('high') || severity.includes('eleve')) return 4;
  if (severity.includes('medium') || severity.includes('moyen')) return 3;
  if (severity.includes('low') || severity.includes('faible')) return 2;
  return 1;
}

export function mergeImportedFindings(
  current: RawScanFinding[],
  incoming: RawScanFinding[],
): { findings: RawScanFinding[]; addedCount: number; duplicateCount: number } {
  const findings: RawScanFinding[] = [];
  const indexes = new Map<string, number>();
  let addedCount = 0;
  let duplicateCount = 0;

  const addOrMerge = (candidate: RawScanFinding, countAsImport: boolean) => {
    const key = findingKey(candidate);
    const existingIndex = indexes.get(key);
    if (existingIndex === undefined) {
      indexes.set(key, findings.length);
      findings.push({ ...candidate });
      if (countAsImport) addedCount += 1;
      return;
    }

    const existing = findings[existingIndex];
    const evidence = uniqueText(
      [...existing.evidence.split('\n\n'), ...candidate.evidence.split('\n\n')],
      20,
    ).join('\n\n');
    findings[existingIndex] = {
      ...existing,
      rawSeverity: severityRank(candidate.rawSeverity) > severityRank(existing.rawSeverity)
        ? candidate.rawSeverity
        : existing.rawSeverity,
      evidence: evidence.slice(0, MAX_FIELD_LENGTH * 2),
      confidence: candidate.confidence || existing.confidence,
      sourceRecommendation: candidate.sourceRecommendation || existing.sourceRecommendation,
      references: uniqueText([...(existing.references ?? []), ...(candidate.references ?? [])], 20),
      affectedLocations: uniqueText(
        [existing.portOrPath, ...(existing.affectedLocations ?? []), candidate.portOrPath, ...(candidate.affectedLocations ?? [])],
        50,
      ),
    };
    if (countAsImport) duplicateCount += 1;
  };

  current.forEach((finding) => addOrMerge(finding, false));
  incoming.forEach((finding) => addOrMerge(finding, true));

  const usedIds = new Set<string>();
  for (const finding of findings) {
    const baseId = finding.id || finding.sourceTool.toUpperCase();
    let uniqueId = baseId;
    let suffix = 2;
    while (usedIds.has(uniqueId)) uniqueId = `${baseId}-${suffix++}`;
    finding.id = uniqueId;
    usedIds.add(uniqueId);
  }

  return { findings, addedCount, duplicateCount };
}
