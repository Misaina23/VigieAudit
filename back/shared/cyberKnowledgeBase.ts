import type { AuditFindingSeverity, AuditMission } from './types/audit';

export interface WstgCheckpointDefinition {
  id: string;
  code: string;
  domain: string;
  title: string;
  objective: string;
  defensiveCheckMethod: string;
  remediationStandard: string;
}

export const WSTG_AUDIT_ITEMS: WstgCheckpointDefinition[] = [
  {
    id: 'WSTG-INFO-02',
    code: 'WSTG-INFO-02',
    domain: 'Collecte & Empreinte',
    title: 'Empreinte serveur et divulgation de bannières',
    objective: 'Vérifier que les en-têtes HTTP (Server, X-Powered-By) et pages d’erreur ne révèlent pas de versions exactes.',
    defensiveCheckMethod: 'Analyser les en-têtes passifs et codes HTTP d’erreur contrôlés sans scan intrusif.',
    remediationStandard: 'Supprimer X-Powered-By et masquer la version dans Server (ex. server_tokens off).',
  },
  {
    id: 'WSTG-CONF-05',
    code: 'WSTG-CONF-05',
    domain: 'Configuration HTTP',
    title: 'En-têtes de sécurité HTTP, CORS et méthodes',
    objective: 'Garantir la présence de CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy et CORS strict.',
    defensiveCheckMethod: 'Contrôler les réponses GET et OPTIONS sur l’URL cible autorisée.',
    remediationStandard: 'Déployer une liste blanche d’origines CORS et des en-têtes défensifs au niveau du reverse-proxy.',
  },
  {
    id: 'WSTG-CRYP-01',
    code: 'WSTG-CRYP-01',
    domain: 'Cryptographie & Transport',
    title: 'Version TLS, validité du certificat et HSTS',
    objective: 'Exiger TLS 1.2/1.3 avec chiffrement fort, certificat valide et redirection HTTPS systématique.',
    defensiveCheckMethod: 'Inspecter la poignée de main TLS et les redirections HTTP -> HTTPS.',
    remediationStandard: 'Désactiver TLS 1.0/1.1, activer HSTS (max-age >= 31536000) et renouveler les certificats automatiquement.',
  },
  {
    id: 'WSTG-ATHN-02',
    code: 'WSTG-ATHN-02',
    domain: 'Authentification',
    title: 'Robustesse des mots de passe, verrouillage et MFA',
    objective: 'Vérifier l’existence de limitation de débit sur /login, messages d’erreur génériques et support MFA.',
    defensiveCheckMethod: 'Revue architecturale et vérification contrôlée avec comptes de test dédiés.',
    remediationStandard: 'Appliquer scrypt/Argon2id, un verrouillage progressif par IP/compte et des réponses génériques.',
  },
  {
    id: 'WSTG-SESS-02',
    code: 'WSTG-SESS-02',
    domain: 'Gestion de session',
    title: 'Attributs des cookies et invalidation de session',
    objective: 'Confirmer HttpOnly, Secure, SameSite sur les cookies de session et la révocation côté serveur à la déconnexion.',
    defensiveCheckMethod: 'Inspecter les en-têtes Set-Cookie et tester la révocation d’un jeton de test.',
    remediationStandard: 'Positionner HttpOnly; Secure; SameSite=Lax/Strict et révoquer le JTI/session en base à la déconnexion.',
  },
  {
    id: 'WSTG-ATHZ-02',
    code: 'WSTG-ATHZ-02',
    domain: 'Contrôle d’accès',
    title: 'Prévention IDOR et contrôle d’accès horizontal',
    objective: 'Vérifier que chaque ressource vérifie côté serveur l’appartenance à l’utilisateur ou l’organisation.',
    defensiveCheckMethod: 'Contrôle croisé entre deux comptes de test synthétiques non privilégiés dans la portée autorisée.',
    remediationStandard: 'Valider systématiquement ownership/organisation côté serveur et utiliser des UUID non prévisibles.',
  },
  {
    id: 'WSTG-ATHZ-03',
    code: 'WSTG-ATHZ-03',
    domain: 'Contrôle d’accès',
    title: 'Séparation des privilèges (Contrôle vertical)',
    objective: 'S’assurer qu’un compte standard ne peut invoquer aucune route réservée aux administrateurs.',
    defensiveCheckMethod: 'Audit des middlewares RBAC et vérification avec un compte de test lecture seule.',
    remediationStandard: 'Appliquer un principe de refus par défaut et vérifier le rôle côté serveur sur chaque route API.',
  },
  {
    id: 'WSTG-INPV-01',
    code: 'WSTG-INPV-01',
    domain: 'Validation des entrées',
    title: 'Protection contre les injections (SQL, XSS, OS)',
    objective: 'Garantir l’usage de requêtes paramétrées, validation de schéma strict et encodage contextuel des sorties.',
    defensiveCheckMethod: 'Revue de code défensive et consolidation des résultats DAST/SAST/SARIF importés.',
    remediationStandard: 'Interdire toute concaténation SQL/shell, valider les types en entrée et échapper côté client/serveur.',
  },
  {
    id: 'WSTG-INPV-19',
    code: 'WSTG-INPV-19',
    domain: 'Validation des entrées',
    title: 'Protection contre le SSRF sur appels sortants',
    objective: 'Bloquer l’accès aux adresses privées, loopback et métadonnées cloud depuis les URL fournies par l’utilisateur.',
    defensiveCheckMethod: 'Audit des fonctions d’import/webhook et validation DNS préalable + épinglage IP.',
    remediationStandard: 'Valider la résolution DNS avant connexion, bloquer RFC1918/loopback/link-local et désactiver les redirections.',
  },
  {
    id: 'WSTG-BUSL-01',
    code: 'WSTG-BUSL-01',
    domain: 'Logique métier',
    title: 'Limitation de débit et intégrité des workflows',
    objective: 'Empêcher les abus de workflow, contournements d’étapes ou saturation applicative.',
    defensiveCheckMethod: 'Revue des machines à états côté serveur et des politiques de rate-limiting.',
    remediationStandard: 'Valider chaque transition d’état côté serveur et appliquer un quota par utilisateur/IP.',
  },
  {
    id: 'WSTG-CLNT-01',
    code: 'WSTG-CLNT-01',
    domain: 'Sécurité côté client',
    title: 'CSP stricte, SRI et sécurité DOM',
    objective: 'Prévenir le chargement de scripts non approuvés et l’altération de dépendances CDN.',
    defensiveCheckMethod: 'Inspecter la politique Content-Security-Policy et les attributs integrity sur les scripts externes.',
    remediationStandard: 'Supprimer unsafe-inline/unsafe-eval, imposer des nonces/hashes et ajouter integrity="sha384-..." aux CDN.',
  },
  {
    id: 'WSTG-ERRH-01',
    code: 'WSTG-ERRH-01',
    domain: 'Journalisation & Erreurs',
    title: 'Gestion des erreurs et journalisation de sécurité',
    objective: 'Vérifier l’absence de stack traces publiques et la traçabilité immuable des événements critiques.',
    defensiveCheckMethod: 'Audit des réponses d’erreur applicatives et vérification de l’intégrité des journaux.',
    remediationStandard: 'Retourner des messages génériques côté client et journaliser les accès/échecs dans un registre protégé.',
  },
];

export interface VulnerabilityTemplate {
  id: string;
  title: string;
  category: string;
  owaspCategory: string;
  cwe: string;
  severity: AuditFindingSeverity;
  cvssVector: string;
  cvssScore: number;
  defaultPortOrPath: string;
  evidenceTemplate: string;
  remediationAdvice: string;
}

export const VULNERABILITY_TEMPLATES: VulnerabilityTemplate[] = [
  {
    id: 'tpl-idor',
    title: 'Contrôle d’accès horizontal insuffisant (IDOR)',
    category: 'Contrôle d’accès',
    owaspCategory: 'A01:2021',
    cwe: 'CWE-639',
    severity: 'Élevé',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N',
    cvssScore: 7.1,
    defaultPortOrPath: '/api/v1/ressources/{id}',
    evidenceTemplate: 'Un compte de test A a pu consulter ou modifier une ressource appartenant au compte de test B en changeant l’identifiant dans l’URL.',
    remediationAdvice: 'Vérifier systématiquement côté serveur que l’utilisateur authentifié est propriétaire ou membre autorisé de l’organisation avant de charger/modifier la ressource.',
  },
  {
    id: 'tpl-privesc',
    title: 'Contrôle de rôle manquant sur endpoint d’administration',
    category: 'Contrôle d’accès',
    owaspCategory: 'A01:2021',
    cwe: 'CWE-269',
    severity: 'Élevé',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    cvssScore: 8.8,
    defaultPortOrPath: '/api/admin/*',
    evidenceTemplate: 'Un utilisateur standard a reçu une réponse HTTP 200 sur une action administrative alors que le rôle administrateur était requis.',
    remediationAdvice: 'Imposer un middleware RBAC explicite sur chaque route sensible avec principe de refus par défaut côté serveur.',
  },
  {
    id: 'tpl-sqli',
    title: 'Absence de paramétrage SQL observée sur paramètre applicatif',
    category: 'Validation des entrées',
    owaspCategory: 'A03:2021',
    cwe: 'CWE-89',
    severity: 'Critique',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cvssScore: 9.8,
    defaultPortOrPath: '/api/search',
    evidenceTemplate: 'Une erreur de syntaxe SQL ou un comportement anormal du SGBD a été observé dans la réponse suite à une entrée contenant un caractère de délimitation.',
    remediationAdvice: 'Remplacer toute concaténation de chaîne par des requêtes préparées/paramétrées et activer une validation stricte des types côté serveur.',
  },
  {
    id: 'tpl-xss',
    title: 'Défaut d’encodage contextuel exposant à un XSS',
    category: 'Validation des entrées',
    owaspCategory: 'A03:2021',
    cwe: 'CWE-79',
    severity: 'Moyen',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    cvssScore: 6.1,
    defaultPortOrPath: '/recherche',
    evidenceTemplate: 'Une saisie utilisateur est réinjectée sans échappement HTML/attribut dans le DOM, permettant potentiellement l’interprétation de balises.',
    remediationAdvice: 'Encoder contextuellement toutes les sorties HTML, interdire les injections HTML brutes et déployer une Content-Security-Policy stricte sans unsafe-inline.',
  },
  {
    id: 'tpl-csrf',
    title: 'Absence de jeton anti-CSRF sur action modifiant l’état',
    category: 'Authentification & Session',
    owaspCategory: 'A07:2021',
    cwe: 'CWE-352',
    severity: 'Moyen',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N',
    cvssScore: 6.5,
    defaultPortOrPath: '/api/account/update',
    evidenceTemplate: 'La requête modifiant les paramètres du compte est acceptée via cookie de session sans jeton anti-CSRF ni vérification stricte d’origine.',
    remediationAdvice: 'Ajouter des jetons anti-CSRF par session (ou en-tête Authorization Bearer hors cookies) et positionner SameSite=Lax/Strict sur tous les cookies.',
  },
  {
    id: 'tpl-cookies',
    title: 'Cookies de session sans drapeaux HttpOnly / Secure / SameSite',
    category: 'Gestion de session',
    owaspCategory: 'A02:2021',
    cwe: 'CWE-614',
    severity: 'Moyen',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
    cvssScore: 5.4,
    defaultPortOrPath: 'HTTPS/443',
    evidenceTemplate: 'L’en-tête Set-Cookie émis lors de la connexion ne comporte pas les attributs HttpOnly, Secure ou SameSite.',
    remediationAdvice: 'Configurer systématiquement Set-Cookie avec HttpOnly; Secure; SameSite=Lax (ou Strict) sur l’ensemble des cookies d’authentification.',
  },
  {
    id: 'tpl-cors',
    title: 'Politique CORS permissive reflétant une origine tierce',
    category: 'Configuration HTTP',
    owaspCategory: 'A01:2021',
    cwe: 'CWE-942',
    severity: 'Élevé',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N',
    cvssScore: 7.1,
    defaultPortOrPath: '/api/*',
    evidenceTemplate: 'Le serveur répond avec Access-Control-Allow-Origin reflétant une origine arbitraire et Access-Control-Allow-Credentials: true.',
    remediationAdvice: 'Valider Access-Control-Allow-Origin contre une liste blanche explicite de domaines de confiance et éviter la combinaison wildcard + credentials.',
  },
  {
    id: 'tpl-headers',
    title: 'En-têtes de sécurité HTTP manquants ou permissifs',
    category: 'Configuration HTTP',
    owaspCategory: 'A05:2021',
    cwe: 'CWE-693',
    severity: 'Moyen',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
    cvssScore: 4.3,
    defaultPortOrPath: '/',
    evidenceTemplate: 'Les en-têtes Content-Security-Policy, Strict-Transport-Security, X-Frame-Options et X-Content-Type-Options sont absents ou trop permissifs.',
    remediationAdvice: 'Appliquer les en-têtes de durcissement HTTP sur le serveur web ou le reverse-proxy (CSP stricte, HSTS 1 an, DENY, nosniff).',
  },
  {
    id: 'tpl-ssrf',
    title: 'Validation insuffisante d’URL distante (Risque SSRF)',
    category: 'Validation des entrées',
    owaspCategory: 'A10:2021',
    cwe: 'CWE-918',
    severity: 'Élevé',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
    cvssScore: 7.7,
    defaultPortOrPath: '/api/webhook',
    evidenceTemplate: 'Le serveur accepte des URL cibles sans filtrer les plages d’adresses IP privées, loopback ou de métadonnées.',
    remediationAdvice: 'Résoudre le DNS avant connexion, bloquer toutes les IP privées/réservées (RFC1918, 127.0.0.0/8, 169.254.0.0/16), épingler l’IP résolue et bloquer les redirections.',
  },
  {
    id: 'tpl-error',
    title: 'Divulgation de trace technique ou erreur détaillée',
    category: 'Fuite d’information',
    owaspCategory: 'A09:2021',
    cwe: 'CWE-209',
    severity: 'Moyen',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    cvssScore: 5.3,
    defaultPortOrPath: '/api/*',
    evidenceTemplate: 'Une requête malformée retourne une stack trace complète exposant les chemins internes et les versions de bibliothèques.',
    remediationAdvice: 'Désactiver le mode debug en production, retourner un identifiant d’incident générique au client et conserver le détail technique uniquement dans les logs serveur.',
  },
];

export interface HardeningRecommendationBlock {
  id: string;
  title: string;
  priority: 'Haute' | 'Moyenne' | 'Standard';
  reason: string;
  nginxSnippet: string;
  expressSnippet: string;
}

export function buildHardeningSheet(mission: AuditMission): HardeningRecommendationBlock[] {
  const blocks: HardeningRecommendationBlock[] = [];
  const passive = mission.passiveRecon;
  const headers = passive?.http.securityHeaders ?? {};
  const findingsText = mission.rawImportedFindings
    .map((f) => `${f.title} ${f.evidence}`)
    .join(' ')
    .toLowerCase();

  const missingHeaders = Object.entries(headers)
    .filter(([, info]) => info.assessment !== 'ok')
    .map(([name]) => name);

  if (missingHeaders.length > 0 || /en-têtes de sécurité|csp|hsts|x-frame/.test(findingsText) || !passive) {
    blocks.push({
      id: 'hardening-headers',
      title: 'En-têtes de sécurité HTTP & Politique CSP',
      priority: 'Haute',
      reason:
        missingHeaders.length > 0
          ? `En-têtes manquants ou permissifs détectés : ${missingHeaders.join(', ')}.`
          : 'Socle de défense navigateur recommandé pour toute application web en production.',
      nginxSnippet: [
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'; base-uri \'self\'" always;',
        'add_header X-Frame-Options "DENY" always;',
        'add_header X-Content-Type-Options "nosniff" always;',
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
        'server_tokens off;',
      ].join('\n'),
      expressSnippet: [
        "import helmet from 'helmet';",
        'app.disable("x-powered-by");',
        'app.use(helmet({',
        '  frameguard: { action: "deny" },',
        '  hsts: { maxAge: 31536000, includeSubDomains: true },',
        '  contentSecurityPolicy: {',
        "    directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], frameAncestors: [\"'none'\"] }",
        '  }',
        '}));',
      ].join('\n'),
    });
  }

  const weakCookies =
    (passive?.http.cookiesSummary ?? []).some((c) => !c.httpOnly || !c.secure || !c.sameSite) ||
    /cookie|httponly|samesite/.test(findingsText);

  if (weakCookies || !passive) {
    blocks.push({
      id: 'hardening-cookies',
      title: 'Durcissement des cookies de session',
      priority: weakCookies ? 'Haute' : 'Moyenne',
      reason: weakCookies
        ? 'Un ou plusieurs cookies observés n’appliquent pas tous les drapeaux HttpOnly, Secure ou SameSite.'
        : 'Protection préventive contre le vol de session (XSS) et les requêtes intersites (CSRF).',
      nginxSnippet: 'proxy_cookie_flags ~ secure httponly samesite=lax;',
      expressSnippet: [
        'res.cookie("session_id", token, {',
        '  httpOnly: true,',
        '  secure: true,',
        '  sameSite: "lax",',
        '  path: "/",',
        '  maxAge: 3600 * 1000',
        '});',
      ].join('\n'),
    });
  }

  const corsIssue = /cors|access-control-allow-origin/.test(findingsText);
  if (corsIssue) {
    blocks.push({
      id: 'hardening-cors',
      title: 'Restriction stricte de la politique CORS',
      priority: 'Haute',
      reason: 'Une réflexion d’origine ou une politique CORS trop permissive a été signalée.',
      nginxSnippet: [
        'set $cors_origin "";',
        `if ($http_origin ~* "^https://(${mission.targetHostname.replace(/\./g, '\\.')})$") { set $cors_origin $http_origin; }`,
        'add_header Access-Control-Allow-Origin $cors_origin always;',
        'add_header Vary "Origin" always;',
      ].join('\n'),
      expressSnippet: [
        `const ALLOWED_ORIGINS = new Set(["https://${mission.targetHostname}"]);`,
        'app.use((req, res, next) => {',
        '  const origin = req.headers.origin;',
        '  if (origin && ALLOWED_ORIGINS.has(origin)) {',
        '    res.setHeader("Access-Control-Allow-Origin", origin);',
        '    res.setHeader("Vary", "Origin");',
        '  }',
        '  next();',
        '});',
      ].join('\n'),
    });
  }

  const tlsIssue =
    (passive && (!passive.tls.valid || (passive.tls.daysRemaining !== undefined && passive.tls.daysRemaining < 30))) ||
    /tls|ssl|certificat|cipher/.test(findingsText);
  if (tlsIssue || !passive) {
    blocks.push({
      id: 'hardening-tls',
      title: 'Politique cryptographique TLS 1.2 / 1.3',
      priority: tlsIssue ? 'Haute' : 'Standard',
      reason: tlsIssue
        ? 'Anomalie ou échéance proche détectée sur la configuration TLS du serveur cible.'
        : 'Configuration cryptographique moderne recommandée (AEAD / PFS uniquement).',
      nginxSnippet: [
        'ssl_protocols TLSv1.2 TLSv1.3;',
        'ssl_prefer_server_ciphers off;',
        'ssl_session_timeout 1d;',
        'ssl_session_tickets off;',
      ].join('\n'),
      expressSnippet: [
        '// Forcer TLS >= 1.2 au terminateur Node/HTTPS ou reverse-proxy frontal',
        'const tlsOptions = { minVersion: "TLSv1.2" };',
      ].join('\n'),
    });
  }

  return blocks;
}
