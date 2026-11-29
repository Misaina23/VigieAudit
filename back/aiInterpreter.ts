import { GoogleGenAI, Type } from '@google/genai';
import type {
  AiInterpretation,
  AuditMission,
  RawScanFinding,
} from '../shared/types/audit.ts';

function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error(
      'GEMINI_API_KEY non configurée sur le serveur. Veuillez vérifier le panneau Settings > Secrets.',
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export async function interpretAuditFindingsWithAi(
  mission: AuditMission,
  allFindings: RawScanFinding[],
): Promise<AiInterpretation> {
  if (allFindings.length === 0) {
    throw new Error(
      'Aucun résultat brut disponible pour l’interprétation IA. Exécutez d’abord une reconnaissance passive ou importez des résultats de scan.',
    );
  }

  const ai = getAiClient();
  const model = 'gemini-4-hydrogen';

  const contextPayload = {
    missionRef: mission.refMission,
    client: mission.clientName,
    targetUrl: mission.targetUrl,
    authorizedDomains: mission.authorizedDomains,
    exclusions: mission.exclusions,
    passiveSummary: mission.passiveRecon
      ? {
          resolvedIps: mission.passiveRecon.resolvedIps,
          tlsValid: mission.passiveRecon.tls.valid,
          tlsProtocol: mission.passiveRecon.tls.protocol,
          tlsDaysRemaining: mission.passiveRecon.tls.daysRemaining,
          technologies: mission.passiveRecon.http.detectedTechnologies,
          statusCode: mission.passiveRecon.http.statusCode,
        }
      : null,
    rawFindings: allFindings.slice(0, 45),
  };

  const systemInstruction = `Tu es un consultant senior en cybersécurité défensive (audit web autorisé).
RÈGLES STRICTES ET NON NÉGOCIABLES :
1. Réponds exclusivement en français professionnel, clair et structuré.
2. Tu es un interprète défensif uniquement : NE GÉNÈRE JAMAIS de code d'exploitation, de payloads offensifs (XSS, SQLi, RCE), ni de scripts d'attaque.
3. Pour chaque résultat brut fourni :
   - Évalue la criticité réelle ('Critique', 'Élevé', 'Moyen', 'Faible', ou 'Informatif') avec une estimation CVSS v3.1 réaliste (0.0 à 10.0) et une justification claire.
   - Vulgarise l'impact métier en langage clair pour le client.
   - Analyse s'il s'agit probablement d'un faux positif (isLikelyFalsePositive) en expliquant pourquoi (falsePositiveReason) lorsque c'est pertinent.
   - Fournis des recommandations de correction strictement défensives (defensiveRemediation) et, si utile, un extrait de configuration défensive (ex. en-tête Nginx, directive CSP, option de cookie) dans configurationExample.
4. Rédige un résumé exécutif accessible à la direction, 3 à 5 priorités d'action ordonnées, et une note de conformité rappelant que ces résultats concernent uniquement le périmètre autorisé.`;

  const response = await ai.models.generateContent({
    model,
    contents: `Analyse et priorise ces résultats bruts d'audit de sécurité web :\n${JSON.stringify(
      contextPayload,
      null,
      2,
    )}`,
    config: {
      systemInstruction,
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          executiveSummary: {
            type: Type.STRING,
            description: 'Résumé exécutif en langage clair pour la direction et les équipes techniques.',
          },
          overallRiskLevel: {
            type: Type.STRING,
            description: "Niveau de risque global parmi: Critique, Élevé, Moyen, Faible, Informatif",
          },
          keyPriorities: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: 'Liste ordonnée de 3 à 5 actions prioritaires défensives.',
          },
          complianceNote: {
            type: Type.STRING,
            description: 'Note de conformité et de périmètre autorisé.',
          },
          findings: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                findingId: { type: Type.STRING },
                title: { type: Type.STRING },
                severity: {
                  type: Type.STRING,
                  description: "Criticité parmi: Critique, Élevé, Moyen, Faible, Informatif",
                },
                cvssEstimate: { type: Type.NUMBER },
                justification: { type: Type.STRING },
                plainLanguageImpact: { type: Type.STRING },
                isLikelyFalsePositive: { type: Type.BOOLEAN },
                falsePositiveReason: { type: Type.STRING },
                defensiveRemediation: { type: Type.STRING },
                configurationExample: { type: Type.STRING },
              },
              required: [
                'findingId',
                'title',
                'severity',
                'cvssEstimate',
                'justification',
                'plainLanguageImpact',
                'isLikelyFalsePositive',
                'defensiveRemediation',
              ],
            },
          },
        },
        required: [
          'executiveSummary',
          'overallRiskLevel',
          'keyPriorities',
          'complianceNote',
          'findings',
        ],
      },
    },
  });

  const text = (response.text ?? '{}').trim();
  const parsed = JSON.parse(text) as Omit<AiInterpretation, 'generatedAt' | 'modelUsed'>;

  const normalizeSeverity = (val: string): AiInterpretation['overallRiskLevel'] => {
    const lower = val.toLowerCase();
    if (lower.includes('crit')) return 'Critique';
    if (lower.includes('élev') || lower.includes('elev') || lower.includes('high')) return 'Élevé';
    if (lower.includes('moy') || lower.includes('med')) return 'Moyen';
    if (lower.includes('faib') || lower.includes('low')) return 'Faible';
    return 'Informatif';
  };

  return {
    generatedAt: new Date().toISOString(),
    modelUsed: model,
    executiveSummary: parsed.executiveSummary,
    overallRiskLevel: normalizeSeverity(parsed.overallRiskLevel),
    keyPriorities: parsed.keyPriorities ?? [],
    complianceNote:
      parsed.complianceNote ||
      `Analyse réalisée exclusivement sur le périmètre autorisé (${mission.authorizedDomains.join(', ')}).`,
    findings: (parsed.findings ?? []).map((f) => ({
      ...f,
      severity: normalizeSeverity(f.severity),
      cvssEstimate: Number.isFinite(f.cvssEstimate)
        ? Math.max(0, Math.min(10, Number(f.cvssEstimate.toFixed(1))))
        : 0,
    })),
  };
}
