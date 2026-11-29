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

Cette refonte sépare les processus et les contrats, mais ne constitue pas à elle seule une architecture de production : l'authentification de démonstration et le stockage JSON local doivent être remplacés/renforcés avant exposition. En outre, les profils actifs présents dans l'interface ne correspondent pas encore à une exécution réelle de scanners en conteneur isolé : l'endpoint actuel effectue des contrôles passifs et simule les étapes de progression. Toute intégration ultérieure d'outils doit faire l'objet d'un travail séparé avec autorisation vérifiée, paramètres prédéfinis, isolation et journalisation.
