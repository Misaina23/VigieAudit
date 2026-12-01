import { jsPDF } from 'jspdf';
import type {
  AuditMission,
  FindingRemediationStatus,
  OwaspControlStatus,
  WstgTestStatus,
} from '@shared/types/audit';
import { includeSafetyBoundaries } from '@shared/safetyPolicy';
import { computeMissionSecurityPosture, evaluateMissionOwaspMatrix } from '@shared/owaspCatalog';
import { WSTG_AUDIT_ITEMS } from '@shared/cyberKnowledgeBase';

const REMEDIATION_LABELS: Record<FindingRemediationStatus, string> = {
  open: 'Ouvert',
  in_progress: 'En cours',
  fixed: 'Corrigé',
  accepted_risk: 'Risque accepté',
};

const OWASP_STATUS_LABELS: Record<OwaspControlStatus, string> = {
  not_evaluated: 'Non évalué',
  compliant: 'Conforme',
  partial: 'Partiel',
  non_compliant: 'Non conforme',
  not_applicable: 'Non applicable',
};

const WSTG_STATUS_LABELS: Record<WstgTestStatus, string> = {
  not_tested: 'Non testé',
  passed: 'Conforme',
  issue_found: 'Anomalie détectée',
  not_applicable: 'Non applicable',
};

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatDateFr(iso: string): string {
  try {
    return new Intl.DateTimeFormat('fr-FR', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function exportMissionPdf(mission: AuditMission): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 16;
  const maxLineWidth = pageWidth - margin * 2;
  let y = 18;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 16) {
      doc.addPage();
      y = 18;
    }
  };

  const addWrappedText = (text: string, fontSize: number, bold = false, color: [number, number, number] = [15, 23, 42]) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(text, maxLineWidth) as string[];
    const lineHeight = fontSize * 0.45;
    for (const line of lines) {
      ensureSpace(lineHeight + 2);
      doc.text(line, margin, y);
      y += lineHeight;
    }
  };

  // Header
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 28, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.text("VigieAudit — Rapport d'Audit de Sécurité Web", margin, 13);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.text(`Référence : ${mission.refMission}  |  Généré le ${formatDateFr(new Date().toISOString())}`, margin, 21);

  y = 38;

  // Section 1: Metadata
  addWrappedText('1. Périmètre autorisé et traçabilité', 12, true);
  y += 2;
  const metaRows = [
    `Client : ${mission.clientName}`,
    `Consultant auditeur : ${mission.consultantName}`,
    `Cible principale : ${mission.targetUrl}`,
    `Portée autorisée : ${mission.authorizedDomains.join(', ')}`,
    `Exclusions : ${mission.exclusions.length > 0 ? mission.exclusions.join(', ') : 'Aucune'}`,
    `Référence d'autorisation : ${mission.authorizationRef}`,
    `Période autorisée (UTC) : ${mission.authorizationStartDate ?? 'non renseignée'} au ${mission.authorizationEndDate ?? 'non renseignée'}`,
    `Empreinte preuve chiffrée : ${mission.proofEncryptedFingerprint}`,
    `Date du test : ${formatDateFr(mission.updatedAt)}`,
  ];
  for (const row of metaRows) {
    addWrappedText(row, 9.5, false, [51, 65, 85]);
    y += 1;
  }

  y += 4;
  doc.setDrawColor(226, 232, 240);
  doc.line(margin, y, pageWidth - margin, y);
  y += 7;

  // Section 2: AI Executive Summary
  addWrappedText('2. Résumé exécutif et priorités', 12, true);
  y += 2;
  if (mission.aiInterpretation) {
    const ai = mission.aiInterpretation;
    addWrappedText(`Niveau de risque global estimé : ${ai.overallRiskLevel} (Modèle : ${ai.modelUsed})`, 10, true, [2, 132, 199]);
    y += 2;
    addWrappedText(ai.executiveSummary, 9.5, false, [30, 41, 59]);
    y += 3;
    if (ai.keyPriorities.length > 0) {
      addWrappedText('Actions prioritaires recommandées :', 10, true);
      y += 1.5;
      ai.keyPriorities.forEach((p, idx) => {
        addWrappedText(`${idx + 1}. ${p}`, 9.5, false, [51, 65, 85]);
        y += 1;
      });
    }
    if (ai.verificationPlan?.length) {
      addWrappedText('Plan de vérification non destructif (exécution manuelle) :', 10, true);
      y += 1.5;
      ai.verificationPlan.forEach((step, idx) => {
        addWrappedText(`${idx + 1}. ${step}`, 9.5, false, [51, 65, 85]);
        y += 1;
      });
    }
    if (ai.deltaComparison) {
      y += 2;
      addWrappedText('Évolution par rapport à l’analyse précédente :', 10, true, [29, 78, 216]);
      addWrappedText(ai.deltaComparison.summaryText, 9, false, [51, 65, 85]);
    }
  } else {
    addWrappedText(
      "L'interprétation IA n'a pas encore été générée pour cette mission. Seules les données techniques brutes sont incluses ci-dessous.",
      9.5,
      false,
      [100, 116, 139],
    );
  }

  y += 5;

  const posture = computeMissionSecurityPosture(mission);
  const owaspMatrix = evaluateMissionOwaspMatrix(mission);
  addWrappedText('2b. Score de posture et couverture OWASP Top 10 / ASVS', 11.5, true);
  y += 2;
  addWrappedText(
    `Score de posture défensive : ${posture.score}/100 (Note ${posture.grade}) · Taux de remédiation : ${posture.remediationRatePercent}% · Constats actifs : ${posture.activeFindings} · Corrigés : ${posture.fixedFindings} · Couverture OWASP : ${posture.owaspEvaluatedCount}/${posture.owaspTotalCount}`,
    9,
    false,
    [30, 41, 59],
  );
  y += 2;
  for (const item of owaspMatrix) {
    ensureSpace(8);
    addWrappedText(
      `${item.definition.code} (${item.definition.asvsChapter}) — ${item.definition.title} : ${OWASP_STATUS_LABELS[item.effectiveStatus]} (${item.openCount} ouvert(s), ${item.fixedCount} corrigé(s))${item.note ? ` · Note : ${item.note}` : ''}`,
      8.5,
      false,
      [51, 65, 85],
    );
  }

  y += 4;
  ensureSpace(14);
  addWrappedText('2c. Feuille de contrôle méthodologique OWASP WSTG v4.2', 11.5, true);
  y += 2;
  const wstgCompletedCount = WSTG_AUDIT_ITEMS.filter((item) => {
    const st = mission.wstgChecklist?.[item.id]?.status ?? 'not_tested';
    return st !== 'not_tested';
  }).length;
  addWrappedText(
    `Avancement WSTG : ${wstgCompletedCount}/${WSTG_AUDIT_ITEMS.length} point(s) vérifié(s).`,
    9,
    false,
    [30, 41, 59],
  );
  y += 1.5;
  for (const item of WSTG_AUDIT_ITEMS) {
    const rec = mission.wstgChecklist?.[item.id];
    const st = rec?.status ?? 'not_tested';
    ensureSpace(8);
    addWrappedText(
      `${item.code} [${item.domain}] — ${item.title} : ${WSTG_STATUS_LABELS[st]}${rec?.note ? ` · Note : ${rec.note}` : ''}`,
      8.5,
      false,
      [51, 65, 85],
    );
  }

  y += 5;

  // Section 3: Prioritized Findings
  addWrappedText('3. Détails des constats et recommandations défensives', 12, true);
  y += 3;

  if (mission.aiInterpretation && mission.aiInterpretation.findings.length > 0) {
    for (const f of mission.aiInterpretation.findings) {
      ensureSpace(26);
      const sourceFinding = mission.rawImportedFindings.find((finding) => finding.id === f.findingId);
      addWrappedText(
        `[${f.severity.toUpperCase()} · CVSS ${f.cvssEstimate.toFixed(1)}${sourceFinding?.cvssVector ? ` (${sourceFinding.cvssVector})` : ''}] ${f.title}${f.isLikelyFalsePositive ? ' (Faux positif probable)' : ''}`,
        10,
        true,
        f.severity === 'Critique' || f.severity === 'Élevé' ? [185, 28, 28] : [15, 23, 42],
      );
      y += 1;
      addWrappedText(`Impact : ${f.plainLanguageImpact}`, 9, false, [51, 65, 85]);
      addWrappedText(`Justification : ${f.justification}`, 9, false, [71, 85, 105]);
      if (sourceFinding) {
        addWrappedText(`Preuve source (${sourceFinding.sourceTool}) : ${sourceFinding.evidence}`, 8.5, false, [71, 85, 105]);
        if (sourceFinding.confidence) {
          addWrappedText(`Confiance indiquée par le scanner : ${sourceFinding.confidence}`, 8.5, false, [71, 85, 105]);
        }
        if (sourceFinding.affectedLocations?.length) {
          addWrappedText(`Emplacements : ${sourceFinding.affectedLocations.join(', ')}`, 8.5, false, [71, 85, 105]);
        }
        if (sourceFinding.references?.length) {
          addWrappedText(`Références : ${sourceFinding.references.join(', ')}`, 8.5, false, [71, 85, 105]);
        }
        if (sourceFinding.sourceRecommendation) {
          addWrappedText(`Recommandation du scanner : ${sourceFinding.sourceRecommendation}`, 8.5, false, [71, 85, 105]);
        }
      }
      if (f.isLikelyFalsePositive && f.falsePositiveReason) {
        addWrappedText(`Analyse faux positif : ${f.falsePositiveReason}`, 9, false, [180, 83, 9]);
      }
      const rem = mission.remediations?.[f.findingId];
      const remLabel = REMEDIATION_LABELS[rem?.status ?? 'open'];
      addWrappedText(`Statut de remédiation : ${remLabel}${rem?.note ? ` — ${rem.note}` : ''}`, 8.5, true, [30, 64, 175]);
      addWrappedText(`Correction défensive : ${f.defensiveRemediation}`, 9, false, [22, 101, 52]);
      if (f.configurationExample) {
        addWrappedText(`Configuration recommandée : ${f.configurationExample}`, 8.5, false, [51, 65, 85]);
      }
      const comments = mission.findingComments?.[f.findingId] ?? [];
      if (comments.length > 0) {
        addWrappedText(
          `Notes d'équipe (${comments.length}) : ${comments.map((c) => `${c.authorName}: ${c.content}`).join(' | ')}`,
          8.5,
          false,
          [71, 85, 105],
        );
      }
      y += 4;
    }
  } else if (mission.rawImportedFindings.length > 0) {
    for (const r of mission.rawImportedFindings) {
      ensureSpace(16);
      const cvssPart = r.cvssScore !== undefined ? ` · CVSS ${r.cvssScore.toFixed(1)}` : '';
      addWrappedText(`[${r.sourceTool.toUpperCase()} · ${r.rawSeverity}${cvssPart}] ${r.title} (${r.portOrPath})`, 9.5, true);
      if (r.cvssVector) addWrappedText(`Vecteur : ${r.cvssVector}${r.owaspCategory ? ` · ${r.owaspCategory}` : ''}`, 8.5, false, [71, 85, 105]);
      addWrappedText(r.evidence, 9, false, [71, 85, 105]);
      if (r.remediationAdvice) addWrappedText(`Correction défensive : ${r.remediationAdvice}`, 8.5, false, [22, 101, 52]);
      if (r.confidence) addWrappedText(`Confiance indiquée par le scanner : ${r.confidence}`, 8.5, false, [71, 85, 105]);
      if (r.affectedLocations?.length) addWrappedText(`Emplacements : ${r.affectedLocations.join(', ')}`, 8.5, false, [71, 85, 105]);
      if (r.references?.length) addWrappedText(`Références : ${r.references.join(', ')}`, 8.5, false, [71, 85, 105]);
      if (r.sourceRecommendation) addWrappedText(`Recommandation du scanner : ${r.sourceRecommendation}`, 8.5, false, [71, 85, 105]);
      const comments = mission.findingComments?.[r.id] ?? [];
      if (comments.length > 0) {
        addWrappedText(
          `Notes d'équipe (${comments.length}) : ${comments.map((c) => `${c.authorName}: ${c.content}`).join(' | ')}`,
          8.5,
          false,
          [71, 85, 105],
        );
      }
      y += 3;
    }
  } else {
    addWrappedText('Aucun constat technique enregistré.', 9.5, false, [100, 116, 139]);
  }

  y += 4;
  ensureSpace(20);
  doc.setDrawColor(226, 232, 240);
  doc.line(margin, y, pageWidth - margin, y);
  y += 6;

  // Section 4: Legal & Compliance Annex
  addWrappedText('4. Mention de conformité et cadre légal', 11, true);
  y += 1.5;
  addWrappedText(
    "Cet audit a été orchestré exclusivement sur le périmètre explicitement autorisé ci-dessus, sans génération ni exécution de code d'exploitation. Avant tout déploiement opérationnel, le processus d'autorisation et les formulaires de consentement doivent être validés par un juriste pour conformité avec la législation malgache applicable à la cybersécurité et à la protection des données.",
    8.5,
    false,
    [100, 116, 139],
  );
  y += 2;
  addWrappedText(
    includeSafetyBoundaries(mission.aiInterpretation?.complianceNote ?? ''),
    8.5,
    false,
    [100, 116, 139],
  );

  doc.save(`${mission.refMission}-${mission.targetHostname}-rapport.pdf`);
}

export function exportMissionWordDoc(mission: AuditMission): void {
  const ai = mission.aiInterpretation;
  const findingsHtml =
    ai && ai.findings.length > 0
      ? ai.findings
          .map((f) => {
            const sourceFinding = mission.rawImportedFindings.find((finding) => finding.id === f.findingId);
            const rem = mission.remediations?.[f.findingId];
            const remLabel = REMEDIATION_LABELS[rem?.status ?? 'open'];
            const comments = mission.findingComments?.[f.findingId] ?? [];
            return `
          <tr>
            <td style="padding:8px;border:1px solid #cbd5e1;font-weight:bold;">
              ${escapeHtml(f.severity)} (CVSS ${f.cvssEstimate.toFixed(1)})<br/>
              ${sourceFinding?.cvssVector ? `<span style="font-size:10px;color:#475569;font-weight:normal;">${escapeHtml(sourceFinding.cvssVector)}</span><br/>` : ''}
              <span style="font-size:11px;color:#1d4ed8;">Statut : ${escapeHtml(remLabel)}</span>
            </td>
            <td style="padding:8px;border:1px solid #cbd5e1;">
              <strong>${escapeHtml(f.title)}</strong>${f.isLikelyFalsePositive ? ' <em>(Faux positif probable)</em>' : ''}<br/>
              <p style="margin:4px 0;">${escapeHtml(f.plainLanguageImpact)}</p>
              <p style="margin:4px 0;color:#475569;">${escapeHtml(f.justification)}</p>
              ${rem?.note ? `<p style="margin:4px 0;color:#1e40af;"><strong>Note de suivi :</strong> ${escapeHtml(rem.note)}</p>` : ''}
              ${sourceFinding ? `<p style="margin:4px 0;color:#475569;"><strong>Preuve source (${escapeHtml(sourceFinding.sourceTool)}) :</strong> ${escapeHtml(sourceFinding.evidence)}</p>` : ''}
              ${sourceFinding?.confidence ? `<p style="margin:4px 0;color:#475569;">Confiance indiquée par le scanner : ${escapeHtml(sourceFinding.confidence)}</p>` : ''}
              ${sourceFinding?.affectedLocations?.length ? `<p style="margin:4px 0;color:#475569;">Emplacements : ${escapeHtml(sourceFinding.affectedLocations.join(', '))}</p>` : ''}
              ${sourceFinding?.references?.length ? `<p style="margin:4px 0;color:#475569;">Références : ${escapeHtml(sourceFinding.references.join(', '))}</p>` : ''}
              ${sourceFinding?.sourceRecommendation ? `<p style="margin:4px 0;color:#475569;">Recommandation du scanner : ${escapeHtml(sourceFinding.sourceRecommendation)}</p>` : ''}
              ${comments.length > 0 ? `<p style="margin:4px 0;color:#334155;"><strong>Notes d'équipe :</strong> ${comments.map((c) => `${escapeHtml(c.authorName)}: ${escapeHtml(c.content)}`).join(' · ')}</p>` : ''}
            </td>
            <td style="padding:8px;border:1px solid #cbd5e1;">
              ${escapeHtml(f.defensiveRemediation)}
              ${f.configurationExample ? `<pre style="background:#f1f5f9;padding:6px;margin-top:6px;font-size:11px;">${escapeHtml(f.configurationExample)}</pre>` : ''}
            </td>
          </tr>`;
          })
          .join('')
      : mission.rawImportedFindings
          .map(
            (r) => {
              const comments = mission.findingComments?.[r.id] ?? [];
              return `
          <tr>
            <td style="padding:8px;border:1px solid #cbd5e1;">
              ${escapeHtml(r.rawSeverity)} (${escapeHtml(r.sourceTool)})
              ${r.cvssScore !== undefined ? `<br/><span style="font-size:11px;font-weight:bold;">CVSS ${r.cvssScore.toFixed(1)}</span>` : ''}
              ${r.cvssVector ? `<br/><span style="font-size:10px;color:#475569;">${escapeHtml(r.cvssVector)}</span>` : ''}
            </td>
            <td style="padding:8px;border:1px solid #cbd5e1;">
              <strong>${escapeHtml(r.title)}</strong><br/>${escapeHtml(r.portOrPath)}
              ${r.owaspCategory ? ` · ${escapeHtml(r.owaspCategory)}` : ''}
            </td>
            <td style="padding:8px;border:1px solid #cbd5e1;">
              ${escapeHtml(r.evidence)}
              ${r.remediationAdvice ? `<p style="color:#166534;"><strong>Correction défensive :</strong> ${escapeHtml(r.remediationAdvice)}</p>` : ''}
              ${r.confidence ? `<p>Confiance indiquée par le scanner : ${escapeHtml(r.confidence)}</p>` : ''}
              ${r.affectedLocations?.length ? `<p>Emplacements : ${escapeHtml(r.affectedLocations.join(', '))}</p>` : ''}
              ${r.references?.length ? `<p>Références : ${escapeHtml(r.references.join(', '))}</p>` : ''}
              ${r.sourceRecommendation ? `<p>Recommandation du scanner : ${escapeHtml(r.sourceRecommendation)}</p>` : ''}
              ${comments.length > 0 ? `<p><strong>Notes d'équipe :</strong> ${comments.map((c) => `${escapeHtml(c.authorName)}: ${escapeHtml(c.content)}`).join(' · ')}</p>` : ''}
            </td>
          </tr>`;
            },
          )
          .join('');

  const html = `
  <html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word" xmlns="http://www.w3.org/TR/REC-html40">
  <head><meta charset="utf-8"><title>Rapport ${escapeHtml(mission.refMission)}</title></head>
  <body style="font-family:Arial,sans-serif;color:#0f172a;line-height:1.5;">
    <h1 style="color:#0f172a;border-bottom:2px solid #0f172a;padding-bottom:8px;">VigieAudit — Rapport d'Audit de Sécurité Web</h1>
    <p><strong>Référence :</strong> ${escapeHtml(mission.refMission)} · <strong>Date :</strong> ${escapeHtml(formatDateFr(mission.updatedAt))}</p>
    <h2>1. Périmètre autorisé et traçabilité</h2>
    <table style="width:100%;border-collapse:collapse;margin-bottom:16px;">
      <tr><td style="padding:6px;border:1px solid #cbd5e1;width:30%;"><strong>Client</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.clientName)}</td></tr>
      <tr><td style="padding:6px;border:1px solid #cbd5e1;"><strong>Consultant</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.consultantName)}</td></tr>
      <tr><td style="padding:6px;border:1px solid #cbd5e1;"><strong>Cible</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.targetUrl)}</td></tr>
      <tr><td style="padding:6px;border:1px solid #cbd5e1;"><strong>Portée autorisée</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.authorizedDomains.join(', '))}</td></tr>
      <tr><td style="padding:6px;border:1px solid #cbd5e1;"><strong>Exclusions</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.exclusions.join(', ') || 'Aucune')}</td></tr>
      <tr><td style="padding:6px;border:1px solid #cbd5e1;"><strong>Référence d'autorisation</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.authorizationRef)} (${escapeHtml(mission.proofEncryptedFingerprint)})</td></tr>
      <tr><td style="padding:6px;border:1px solid #cbd5e1;"><strong>Période autorisée (UTC)</strong></td><td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(mission.authorizationStartDate ?? 'Non renseignée')} – ${escapeHtml(mission.authorizationEndDate ?? 'Non renseignée')}</td></tr>
    </table>
    <h2>2. Résumé exécutif</h2>
    <p>${ai ? escapeHtml(ai.executiveSummary) : 'Interprétation IA non encore générée.'}</p>
    ${
      ai && ai.keyPriorities.length > 0
        ? `<h3>Priorités d'action</h3><ol>${ai.keyPriorities.map((p) => `<li>${escapeHtml(p)}</li>`).join('')}</ol>`
        : ''
    }
    ${
      ai?.verificationPlan?.length
        ? `<h3>Plan de vérification non destructif (exécution manuelle)</h3><ol>${ai.verificationPlan.map((step) => `<li>${escapeHtml(step)}</li>`).join('')}</ol><p>Ces suggestions ne sont pas exécutées par l’application. Respectez la période, la portée et les exclusions validées.</p>`
        : ''
    }
    ${(() => {
      const posture = computeMissionSecurityPosture(mission);
      const owaspRows = evaluateMissionOwaspMatrix(mission)
        .map(
          (item) => `
          <tr>
            <td style="padding:6px;border:1px solid #cbd5e1;"><strong>${escapeHtml(item.definition.code)}</strong><br/><span style="font-size:11px;color:#475569;">${escapeHtml(item.definition.asvsChapter)}</span></td>
            <td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(item.definition.title)}</td>
            <td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(OWASP_STATUS_LABELS[item.effectiveStatus])}</td>
            <td style="padding:6px;border:1px solid #cbd5e1;">${item.openCount} ouvert(s) / ${item.fixedCount} corrigé(s)${item.note ? `<br/><span style="font-size:11px;color:#475569;">${escapeHtml(item.note)}</span>` : ''}</td>
          </tr>`,
        )
        .join('');
      const wstgRows = WSTG_AUDIT_ITEMS.map((item) => {
        const rec = mission.wstgChecklist?.[item.id];
        const st = rec?.status ?? 'not_tested';
        return `
          <tr>
            <td style="padding:6px;border:1px solid #cbd5e1;"><strong>${escapeHtml(item.code)}</strong><br/><span style="font-size:11px;color:#475569;">${escapeHtml(item.domain)}</span></td>
            <td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(item.title)}</td>
            <td style="padding:6px;border:1px solid #cbd5e1;">${escapeHtml(WSTG_STATUS_LABELS[st])}</td>
            <td style="padding:6px;border:1px solid #cbd5e1;">${rec?.note ? escapeHtml(rec.note) : '—'}</td>
          </tr>`;
      }).join('');
      return `
        <h2>2b. Score de posture (${posture.score}/100 · Note ${posture.grade}) &amp; Matrice OWASP Top 10 / ASVS</h2>
        <p>Taux de remédiation : <strong>${posture.remediationRatePercent}%</strong> · Constats actifs : ${posture.activeFindings} · Corrigés : ${posture.fixedFindings} · Couverture OWASP : ${posture.owaspEvaluatedCount}/${posture.owaspTotalCount}</p>
        <table style="width:100%;border-collapse:collapse;margin-bottom:16px;">
          <thead><tr style="background:#f1f5f9;"><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Référentiel</th><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Domaine</th><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Statut</th><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Détails</th></tr></thead>
          <tbody>${owaspRows}</tbody>
        </table>
        <h2>2c. Feuille de contrôle méthodologique OWASP WSTG v4.2</h2>
        <table style="width:100%;border-collapse:collapse;margin-bottom:16px;">
          <thead><tr style="background:#f1f5f9;"><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Point WSTG</th><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Contrôle</th><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Statut</th><th style="padding:6px;border:1px solid #cbd5e1;text-align:left;">Note auditeur</th></tr></thead>
          <tbody>${wstgRows}</tbody>
        </table>
      `;
    })()}
    <h2>3. Détails techniques et recommandations défensives</h2>
    <table style="width:100%;border-collapse:collapse;">
      <thead>
        <tr style="background:#f1f5f9;">
          <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Criticité</th>
          <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Constat et impact</th>
          <th style="padding:8px;border:1px solid #cbd5e1;text-align:left;">Recommandation défensive</th>
        </tr>
      </thead>
      <tbody>${findingsHtml || '<tr><td colspan="3" style="padding:8px;border:1px solid #cbd5e1;">Aucun constat enregistré.</td></tr>'}</tbody>
    </table>
    <hr style="margin-top:24px;"/>
    <p style="font-size:11px;color:#64748b;">${escapeHtml(includeSafetyBoundaries(ai?.complianceNote ?? ''))}</p>
    <p style="font-size:11px;color:#64748b;">Note légale : Document généré dans le cadre d'un audit autorisé. Processus et formulaires de consentement à valider par un juriste au regard de la législation malgache applicable à la cybersécurité et à la protection des données.</p>
  </body>
  </html>`;

  const blob = new Blob(['\ufeff', html], { type: 'application/msword' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${mission.refMission}-${mission.targetHostname}-rapport.doc`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function exportMissionJsonArchive(mission: AuditMission): void {
  const blob = new Blob([JSON.stringify(mission, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${mission.refMission}-${mission.targetHostname}-archive.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
