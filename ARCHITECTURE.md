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

Contrats TypeScript partagés : shared/types/
```

- `front/` contient l'interface et les clients HTTP, sans importer de modules Node du backend.
- `back/` contient l'application API et ses services. Elle ne sert ni les fichiers Vite ni le build frontend.
- `shared/types/` contient les contrats de données utilisés des deux côtés, sans dépendance d'exécution.
- `VITE_API_BASE_URL` permet de viser une API sur une autre origine. En production, la configuration recommandée est un reverse proxy HTTPS qui sert le frontend et relaie `/api/*` vers l'API.

## Développement local

Lancer chaque processus dans son propre terminal :

```sh
npm run dev:api
npm run dev
```

Le frontend écoute sur `http://127.0.0.1:5173` et l'API sur `http://127.0.0.1:3000`. Vite relaie `/api/*` vers l'API. `API_PORT`, `API_HOST` et `API_PROXY_TARGET` peuvent adapter ces adresses. L'API est liée à `127.0.0.1` par défaut; ne l'exposer au réseau qu'au travers d'un déploiement configuré et protégé.

Pour un déploiement sur des origines distinctes, définir `VITE_API_BASE_URL` au moment du build et `CORS_ORIGINS` côté API avec les origines frontend exactes. Les secrets backend ne doivent pas être préfixés par `VITE_`.

## Construction et limites actuelles

`npm run build` ne construit que le frontend. Le backend se lance séparément avec `npm start`; il ne sert pas le dossier `dist/`.

L'authentification réelle n'est pas encore configurée : les routes de profils et de session refusent l'accès dans tous les environnements jusqu'à l'intégration d'un fournisseur d'identité. Le stockage JSON local n'est pas adapté à une production multi-utilisateur. Les missions sont limitées côté API à leur consultant créateur ou à l'organisation cliente associée; les journaux d'audit sont réservés aux administrateurs.

Toute nouvelle mission reste en attente jusqu'à l'examen manuel de la preuve par un profil administrateur. Les dates de validité sont obligatoires; l'API bloque les actions avant le début et après la fin de la période (jours UTC inclus), même si la preuve a déjà été approuvée. Les actions de reconnaissance passive, d'import, d'interprétation IA et d'export sont refusées côté API tant que l'approbation et la période active ne sont pas valides. L'administrateur doit consulter la preuve déchiffrée, vérifier notamment sa signature, sa période et sa portée, saisir un motif et confirmer sa décision; l'accès à la preuve et la décision sont inscrits au journal d'audit. Cet examen humain ne vérifie pas cryptographiquement une signature et ne remplace pas une validation juridique.

`AUDIT_ENCRYPTION_KEY` et `AUDIT_SESSION_SECRET` sont obligatoires et doivent faire au moins 32 caractères; conservez-les de façon stable dans un gestionnaire de secrets. Une clé de chiffrement absente ou changée empêche explicitement l'accès aux preuves chiffrées existantes. Les profils d'identité intégrés restent réservés au développement et ne constituent pas une authentification de production.

La reconnaissance DNS/TLS/HTTP passive est réelle et revalide la portée; elle échoue de manière fermée si aucune IP publique n'est vérifiable et épingle les connexions HTTP/TLS à une adresse validée pour éviter une nouvelle résolution DNS à la connexion. Les scans actifs ne sont pas disponibles : l'API les refuse plutôt que de simuler une exécution. Les résultats Nmap/ZAP/Nikto/testssl peuvent être importés depuis des rapports réellement produits. L'application classe les constats d'injection et de contrôle d'accès présents dans ces rapports, sans produire de code d'exploitation ou de payload opérationnel. L'interprétation finale rappelle aussi qu'elle ne fournit pas de contournement actif d'authentification, de scan intrusif en production, d'aide au maintien d'un accès clandestin ou à l'évasion de détection. Une absence de résultat importé signifie « non évalué ».

La réponse HTTP passive indique seulement qu'un serveur a répondu; elle ne teste pas l'authentification ni les autorisations applicatives. Les rapports historiques de scan créés par l'ancienne simulation ne doivent pas être considérés comme preuve d'exécution réelle.
