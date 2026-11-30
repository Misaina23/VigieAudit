# Modèle d’autorisation de test de sécurité

> À compléter, relire et signer par les personnes habilitées avant tout test. Une autorisation doit identifier précisément les systèmes concernés, les dates et les actions permises. Les services de tiers (hébergeur, fournisseur d’identité, CDN, messagerie) sont exclus sauf autorisation distincte de leur propriétaire.

## 1. Identification du système

- **Nom du système / projet :** [nom]
- **Propriétaire ou organisme responsable :** [nom légal / organisme]
- **Responsable technique :** [nom, fonction, courriel, téléphone]
- **URL et noms d’hôte autorisés :** [ex. `https://exemple.org`, `app.exemple.org`]
- **Environnements autorisés :** [staging / production / autres]
- **Hébergeur et services tiers :** [nom ; préciser les services explicitement exclus]
- **Référence de la mission :** [référence]

## 2. Parties

### Mandant — propriétaire ou personne habilitée

- **Nom / organisme :** [nom]
- **Représentant et fonction :** [nom et fonction]
- **Adresse électronique et téléphone :** [coordonnées]
- **Déclaration d’habilitation :** Je confirme être propriétaire du système ou habilité à autoriser les activités définies dans le présent document.

### Mandataire — auditeur ou prestataire

- **Nom / organisme :** [nom]
- **Auditeur(s) autorisé(s) :** [noms]
- **Responsable de mission :** [nom, adresse électronique, téléphone]

## 3. Objet et période

Le mandant autorise le mandataire à effectuer uniquement les vérifications décrites dans la présente autorisation, sur le périmètre défini ci-dessous.

- **Début :** [AAAA-MM-JJ, HH:MM, fuseau horaire]
- **Fin :** [AAAA-MM-JJ, HH:MM, fuseau horaire]
- **Fenêtres de test autorisées :** [jours et heures]
- **Contact d’urgence côté mandant :** [nom, téléphone disponible pendant les tests]
- **Contact d’urgence côté mandataire :** [nom, téléphone disponible pendant les tests]

Tout test hors de cette période nécessite une autorisation écrite actualisée.

## 4. Périmètre autorisé

### Inclus

Indiquer les actifs de manière explicite, sans utiliser de formulation générale telle que « tout ce qui est accessible ».

- **Noms d’hôte / URL :** [liste exacte]
- **Adresses IP et ports, si applicables :** [liste exacte]
- **Fonctionnalités concernées :** [pages, API, formulaires ou rôles concernés]
- **Comptes de test fournis :** [rôles et modalités de remise sécurisée ; ne pas inscrire les mots de passe ici]

### Techniques permises

Cocher et préciser les limites associées :

- [ ] Reconnaissance passive : [sources et limites]
- [ ] Vérifications TLS, DNS et en-têtes HTTP
- [ ] Scan de ports ou de vulnérabilités : [outils, hôtes, ports, débit maximal]
- [ ] Tests applicatifs manuels : [fonctionnalités et familles de contrôles]
- [ ] Tests d’authentification avec comptes de test uniquement
- [ ] Autres : [description précise]

**Débit maximal :** [requêtes/seconde] — **Outils et options :** [liste] — **Limites supplémentaires :** [liste]

## 5. Exclusions et actions interdites

Sauf autorisation écrite distincte, sont interdits :

- déni de service, surcharge volontaire ou test de résistance ;
- génération ou utilisation de code d’exploitation ou de payloads opérationnels d’injection SQL, XSS ou commande ;
- contournement actif de l’authentification ou scan intrusif en production ;
- maintien d’un accès clandestin ou évasion de la détection ;
- accès, modification, suppression ou extraction de données réelles ;
- collecte de secrets, mots de passe ou données personnelles au-delà du strict constat minimal ;
- création de comptes réels, envoi de messages ou toute action qui affecte des utilisateurs ;
- ingénierie sociale, hameçonnage ou usurpation d’identité ;
- persistance, installation de logiciel, porte dérobée ou modification durable du système ;
- tests contre l’infrastructure ou les comptes d’un hébergeur ou d’un tiers non signataire ;
- toute cible, technique ou période non mentionnée comme autorisée ci-dessus.

En cas d’accès accidentel à des données sensibles, l’auditeur cesse immédiatement l’action, limite la consultation au minimum nécessaire, protège les éléments déjà recueillis et prévient le contact d’urgence du mandant.

## 6. Conditions d’exécution et arrêt d’urgence

- Les tests sont réalisés de préférence sur un environnement de staging représentatif.
- Si la production est autorisée, le débit et les fenêtres convenus sont respectés ; aucune action susceptible d’altérer le service ou les données n’est entreprise.
- Le mandant peut demander l’arrêt des tests à tout moment. L’auditeur interrompt également les tests en cas d’impact inattendu, de doute sur le périmètre ou de découverte de données sensibles.
- Les changements de périmètre ou de méthode doivent être approuvés par écrit avant leur mise en œuvre.

## 7. Données, confidentialité et conservation

Les informations obtenues pendant l’audit sont confidentielles et ne sont communiquées qu’aux destinataires désignés ci-dessous, sauf obligation légale applicable.

- **Destinataires du rapport :** [noms / fonctions / coordonnées]
- **Canal de remise sécurisé :** [méthode]
- **Durée de conservation des éléments de preuve :** [durée]
- **Date ou délai de suppression :** [date / délai]

L’auditeur minimise les données collectées, évite de conserver des données personnelles et supprime les éléments de preuve à l’issue de la durée convenue, sous réserve des obligations légales applicables.

## 8. Livrables et signalement

Le mandataire remettra un rapport comprenant les constats vérifiés, leurs limites, leur niveau de risque et des recommandations correctives. Tout constat critique sera signalé sans délai au contact d’urgence, par le canal convenu. Les détails techniques sensibles ne seront pas transmis par un canal non sécurisé.

## 9. Responsabilités

Chaque partie demeure responsable de ses obligations et de ses actes conformément au droit applicable. La présente autorisation établit le consentement du mandant pour les activités expressément décrites pendant la période indiquée ; elle ne couvre ni les activités hors périmètre ni les droits de tiers. Les parties peuvent faire vérifier cette clause et le document par leurs conseils juridiques avant signature.

## 10. Signatures

En signant, les parties confirment avoir lu le périmètre, les exclusions, les dates et les conditions d’arrêt, et autorisent uniquement les activités décrites dans le présent document.

### Pour le mandant

- **Nom :** [nom]
- **Fonction / pouvoir d’autorisation :** [fonction]
- **Date :** [date]
- **Signature :**

### Pour le mandataire

- **Nom :** [nom]
- **Fonction :** [fonction]
- **Date :** [date]
- **Signature :**

---

**Annexe facultative — changements approuvés**

| Date | Modification du périmètre ou des conditions | Approuvée par le mandant | Référence |
|---|---|---|---|
| [date] | [description] | [nom / signature] | [référence] |
