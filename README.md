# WOMA — Web OWASP Massive Auditor

**Audit de sécurité des applications web, basé sur le référentiel OWASP WSTG.**
Logiciel libre (GNU GPL v3) édité par [KRA Axiom](https://kraaxiom.site), Abidjan, Côte d'Ivoire.

[Site officiel](https://woma.kraaxiom.site) · [Documentation](https://woma.kraaxiom.site/docs) · [Télécharger pour Windows](https://woma.kraaxiom.site/telecharger) · [Contribuer](CONTRIBUTING.md) · [Signaler une faille](SECURITY.md)

> **English summary** — WOMA is a free and open-source (GPL-3.0) web application security auditing tool built on the OWASP Web Security Testing Guide: 107 test modules across the 12 WSTG categories, reconnaissance, multi-target and scheduled audits, signed HTML/JSON/PDF reports (Ed25519), and built-in Tor anonymisation. It runs locally in your browser; audit data never leaves your machine. **Use it only on systems you own or are explicitly authorised in writing to test.** Documentation is in French; contributions in English or French are welcome.

---

## ⚠️ Usage autorisé uniquement

WOMA ne doit être utilisé **que sur vos propres systèmes, ou avec l'autorisation écrite et préalable de leur propriétaire**, dans le périmètre et la période autorisés. L'accès ou le maintien frauduleux dans un système informatique est une infraction pénale (notamment loi ivoirienne n° 2013-451 du 19 juin 2013 relative à la lutte contre la cybercriminalité, et lois équivalentes des autres pays). Vous êtes seul responsable de l'usage que vous faites de cet outil. Voir [Usage responsable](https://woma.kraaxiom.site/legal/usage-responsable).

---

## Fonctionnalités

- **Audit OWASP WSTG** : 107 modules répartis en 12 familles (INFO, CONF, IDNT, ATHN, ATHZ, SESS, INPV, ERRH, CRYP, BUSL, CLNT, APIT), audit complet ou module par module.
- **Reconnaissance** : ports et services, technologies et CMS, DNS, sous-domaines, détection CDN/WAF, analyse TLS native.
- **Multi-cibles et planification** : audit d'une liste de cibles (CSV), audits récurrents, comparaison de deux audits.
- **Rapports** HTML, JSON et PDF (français ou anglais), **signés Ed25519** avec une clé propre à chaque installation, et vérification d'intégrité.
- **Anonymisation par Tor** activée par défaut, en mode « fail-closed » : si Tor est indisponible, l'audit est bloqué plutôt que d'exposer l'adresse IP réelle.
- **Interface locale dans le navigateur** : terminal intégré (commandes `kra …`) et vue graphique.
- **Sécurité de l'accès** : aucun identifiant par défaut (compte créé au premier lancement), mot de passe robuste obligatoire, limitation des tentatives, contrôle de l'en-tête Host, protection CSRF.
- **Données locales** : rapports, historique, compte et clé restent sur la machine ; aucune télémétrie.

## Installation

### Utilisateurs Windows

Téléchargez l'installateur sur [woma.kraaxiom.site/telecharger](https://woma.kraaxiom.site/telecharger), vérifiez son empreinte SHA-256, puis suivez le [guide d'installation](https://woma.kraaxiom.site/docs/prise-en-main/installation). Tor est inclus.

### Depuis les sources (développement)

Prérequis : **Python 3.13** (version testée), Git, et Tor (service sur le port 9050 ou Tor Browser ouvert, port 9150) si l'anonymisation est activée.

```bash
git clone <url-de-ce-depot> woma
cd woma
python -m venv .venv
# Windows : .venv\Scripts\activate    —    Linux/macOS : source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

L'interface écoute sur `http://127.0.0.1:5000`. Au premier démarrage, **la console affiche un lien de configuration à usage unique** : ouvrez-le pour créer votre identifiant et votre mot de passe. Les données sont créées dans `config/` et `output/` (jamais versionnés).

Variante « Desktop » (données dans le dossier utilisateur, port libre, ouverture automatique du navigateur, Tor intégré s'il est présent dans `vendor/tor`) :

```bash
python desktop.py
```

Les variables d'environnement disponibles sont décrites dans [`.env.example`](.env.example).

### Docker

```bash
docker compose up -d --build
docker compose logs woma      # lien de configuration initiale
```

`docker-compose.yml` démarre WOMA avec un conteneur Tor séparé. Si vous exposez WOMA au-delà de la machine locale, définissez `WOMA_ALLOWED_HOSTS` et placez-le derrière un reverse proxy HTTPS.

### Construire l'installateur Windows

Prérequis : Visual Studio Build Tools (MSVC), [Nuitka](https://nuitka.net) installé dans le `.venv`, [Inno Setup 6](https://jrsoftware.org/isinfo.php) et GnuPG (fourni avec Git for Windows).

```powershell
# 1. Récupérer Tor et vérifier sa signature GPG (tor.exe n'est pas versionné)
powershell -ExecutionPolicy Bypass -File packaging\fetch_tor.ps1
# 2. Compiler WOMA.exe (Nuitka) puis l'installateur (Inno Setup)
powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
```

Résultat : `dist\installer\WOMA-Setup-<version>.exe`. Le script refuse de produire un build contenant des données privées (identifiants, clé de signature…).

## Utilisation rapide

```text
kra --help                          # aide complète
kra run https://exemple.ci          # audit complet (107 modules)
kra info-02 -s https://exemple.ci   # un seul module (WSTG-INFO-02)
kra report-verify <rapport.pdf>     # vérifier la signature d'un rapport
kra anon                            # vérifier l'anonymisation
```

Documentation complète : [woma.kraaxiom.site/docs](https://woma.kraaxiom.site/docs).

## Structure du projet

```
app.py            Serveur web Flask : interface, API, authentification
desktop.py        Lanceur Desktop (Windows/Linux) : port libre, instance unique, Tor intégré
core/             Moteur d'audit, orchestrateur, rapports, signature, anonymisation, Tor
modules/          107 modules OWASP WSTG, un dossier par famille
scanners/         Ports, services, technologies, DNS, TLS
utils/            Client HTTP, journalisation, utilitaires réseau
config/           Réglages par défaut, chemins, payloads de test (données locales non versionnées)
data/             Signatures, listes de mots, modèles de rapport
templates/        Interface web (terminal, vue graphique) et page de configuration initiale
packaging/        Build Windows : Nuitka, Inno Setup, icône, licence, récupération de Tor
vendor/tor/       Provenance et licences de Tor (binaire récupéré par fetch_tor.ps1)
docker/           Fichiers du conteneur
```

## Contribuer

Les contributions sont les bienvenues : correctifs, nouveaux modules, traductions, documentation. Lisez [CONTRIBUTING.md](CONTRIBUTING.md) et le [code de conduite](CODE_OF_CONDUCT.md). Pour une **faille de sécurité dans WOMA**, n'ouvrez pas de ticket public : suivez [SECURITY.md](SECURITY.md).

## Licence

Copyright © 2026 KRA Axiom.

WOMA est un logiciel libre : vous pouvez le redistribuer et/ou le modifier selon les termes de la **GNU General Public License version 3** ([LICENSE](LICENSE)). Il est distribué **sans aucune garantie**. Les composants tiers (Tor, bibliothèques Python) restent sous leurs propres licences.

OWASP est une marque de l'OWASP Foundation ; WOMA n'est pas affilié à l'OWASP Foundation.
