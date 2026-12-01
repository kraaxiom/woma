# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; numérotation [SemVer](https://semver.org/lang/fr/).

## [1.0.0] — 2026-12-01

Première version publique, open source (GNU GPL v3).

### Fonctionnalités
- 107 modules de test OWASP WSTG, répartis en 12 familles ; audit complet ou module par module.
- Reconnaissance : ports et services, technologies et CMS, DNS, sous-domaines, détection CDN/WAF, analyse TLS native.
- Audit multi-cibles (CSV), audits programmés, comparaison de deux audits.
- Rapports HTML, JSON et PDF (français/anglais) ; signature Ed25519 des rapports PDF et vérification.
- Interface dans le navigateur : terminal intégré et vue graphique.

### Sécurité
- Aucun identifiant par défaut : création du compte au premier lancement par un lien à usage unique, mot de passe robuste obligatoire.
- Limitation des tentatives de connexion, contrôle de l'en-tête Host (anti DNS rebinding), protection CSRF, CORS fermé par défaut.
- Anonymisation par Tor activée par défaut, en mode « fail-closed » ; connexions WebSocket du module WSTG-CLNT-10 via Tor (résolution DNS côté Tor).

### Distribution
- Version Desktop Windows : exécutable Nuitka, installateur Inno Setup (Program Files, raccourcis, commande `woma` dans le PATH, désinstallation propre), Tor officiel intégré et vérifié.
- Image Docker avec conteneur Tor séparé.
