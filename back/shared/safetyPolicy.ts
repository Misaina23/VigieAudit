export const SAFETY_BOUNDARIES =
  'Limites impératives : aucun code d’exploitation ni payload opérationnel d’injection SQL, XSS ou commande ; aucun contournement actif d’authentification ni scan intrusif en production ; aucune aide au maintien d’un accès clandestin ou à l’évasion de détection. L’import d’un rapport ne prouve ni sa provenance ni l’autorisation de l’activité qui l’a produit.';

export function includeSafetyBoundaries(note: string): string {
  const trimmedNote = note.trim();
  if (trimmedNote.includes(SAFETY_BOUNDARIES)) return trimmedNote;
  return trimmedNote ? `${trimmedNote} ${SAFETY_BOUNDARIES}` : SAFETY_BOUNDARIES;
}
