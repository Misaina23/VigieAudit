# Architecture — séparation frontend / backend

## Découpage

```text
Navigateur
    │ HTTPS / JSON
    ▼
Frontend React + Vite (front/)
    │ /api/* en développement via proxy Vite
    ▼
API Express autonome (back/)
    ├── règles métier et validation de portée
    ├── reconnaissance passive
    ├── interprétation et génération des données de rapport
    └── stockage et journal d'audit

Chaque application contient les contrats TypeScript et utilitaires nécessaires dans son propre dossier `shared/`.
```

- `front/` contient l'interface et les clients HTTP, sans importer de modules Node du backend.
- `back/` contient l'application API et ses services. Elle ne sert ni les fichiers Vite ni le build frontend.
- `front/shared/` et `back/shared/` contiennent chacun une copie locale des contrats et utilitaires communs, afin que les deux applications puissent être déployées séparément.
- `VITE_API_BASE_URL` permet de viser une API sur une autre origine. En production, la configuration recommandée est un reverse proxy HTTPS qui sert le frontend et relaie `/api/*` vers l'API.

## Développement local

Lancer chaque processus dans son propre terminal :

```sh
npm run dev:back
npm run dev:front
```

Le frontend écoute sur `http://127.0.0.1:5173` et l'API sur `http://127.0.0.1:3000`. Vite relaie `/api/*` vers l'API. `API_PORT`, `API_HOST` et `API_PROXY_TARGET` peuvent adapter ces adresses. L'API est liée à `127.0.0.1` par défaut; ne l'exposer au réseau qu'au travers d'un déploiement configuré et protégé.

Pour un déploiement sur des origines distinctes, définir `VITE_API_BASE_URL` au moment du build et `CORS_ORIGINS` côté API avec les origines frontend exactes. Les secrets backend ne doivent pas être préfixés par `VITE_`.

## Construction et limites actuelles

`npm run build` construit le frontend dans `front/dist/`. Le backend se lance séparément avec `npm start`; il ne sert pas le build frontend. Ses données persistantes sont stockées dans `back/.audit-data/`. Chaque application dispose de son propre manifeste et de ses dépendances. Pour installer celles du backend sans les remonter à la racine du workspace, utiliser `npm install --prefix back --workspaces=false`; elles sont placées dans `back/node_modules/`.

L'authentification réelle n'est pas encore configurée : les routes de profils et de session refusent l'accès dans tous les environnements jusqu'à l'intégration d'un fournisseur d'identité. Le stockage JSON local n'est pas adapté à une production multi-utilisateur. Les missions sont limitées côté API à leur consultant créateur ou à l'organisation cliente associée; les journaux d'audit sont réservés aux administrateurs.

Toute nouvelle mission reste en attente jusqu'à l'examen manuel de la preuve par un profil administrateur. Les dates de validité sont obligatoires; l'API bloque les actions avant le début et après la fin de la période (jours UTC inclus), même si la preuve a déjà été approuvée. Les actions de reconnaissance passive, d'import, d'interprétation IA et d'export sont refusées côté API tant que l'approbation et la période active ne sont pas valides. L'administrateur doit consulter la preuve déchiffrée, vérifier notamment sa signature, sa période et sa portée, saisir un motif et confirmer sa décision; l'accès à la preuve et la décision sont inscrits au journal d'audit. Cet examen humain ne vérifie pas cryptographiquement une signature et ne remplace pas une validation juridique.

`AUDIT_ENCRYPTION_KEY` et `AUDIT_SESSION_SECRET` sont obligatoires et doivent faire au moins 32 caractères; conservez-les de façon stable dans un gestionnaire de secrets. Une clé de chiffrement absente ou changée empêche explicitement l'accès aux preuves chiffrées existantes. Les profils d'identité intégrés restent réservés au développement et ne constituent pas une authentification de production.

Les vérifications DNS/TLS/HTTP revalident la portée; elles échouent de manière fermée si aucune IP publique n'est vérifiable et épinglent les connexions HTTP/TLS à une adresse validée pour éviter une nouvelle résolution DNS à la connexion. Sur l'unique URL explicitement autorisée, la vérification HTTP envoie un GET de lecture et un OPTIONS, sans suivre les redirections, soumettre de formulaire, appeler les méthodes annoncées ni parcourir d'autres chemins. Les méthodes indiquées par OPTIONS sont un indice de configuration et ne prouvent pas qu'elles sont utilisables. Les scans applicatifs actifs restent indisponibles : l'API les refuse plutôt que de simuler une exécution. Les résultats Nmap/ZAP/Nikto/testssl peuvent être importés depuis des rapports réellement produits. L'import valide les formats et consolide les constats répétés tout en conservant les preuves, emplacements, niveaux de confiance, recommandations et références disponibles pour l'interprétation Gemini et les exports. La provenance du rapport reste déclarative et doit être vérifiée par l'auditeur. L'application classe les constats d'injection et de contrôle d'accès présents dans ces rapports, sans produire de code d'exploitation ou de payload opérationnel. L'interprétation finale rappelle aussi qu'elle ne fournit pas de contournement actif d'authentification, de scan intrusif en production, d'aide au maintien d'un accès clandestin ou à l'évasion de détection. Une absence de résultat importé signifie « non évalué ».

La vérification HTTP effectue un GET de lecture et un OPTIONS sur la seule URL cible, puis inspecte localement un extrait plafonné à 24 Kio pour relever les méthodes annoncées, formulaires à mot de passe non chiffrés, destinations de formulaires externes, ressources HTTP dans une page HTTPS, scripts tiers sans intégrité et références de source maps. Elle ne soumet aucun formulaire, n'appelle pas de méthode annoncée, ne suit pas les redirections et ne télécharge pas les ressources référencées. Ces signaux sont des observations de configuration, pas une preuve d'exploitabilité ; ils n'évaluent ni l'authentification ni les autorisations applicatives. Les rapports historiques de scan créés par l'ancienne simulation ne doivent pas être considérés comme preuve d'exécution réelle.
