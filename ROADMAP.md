# WOMA — Feuille de route (prochaine version avancée)

> Document de planification interne. Rédigé pour Kra Axiom (décisions de priorisation).
> Les éléments ci-dessous **ne sont pas implémentés** : ils sont proposés pour la **version suivante**.
> État au 2 décembre 2026, version actuelle **1.1.0**.

---

## 1. État réel actuel (honnête)

- **107 modules OWASP WSTG v4.2**, répartis en **12 familles** : INFO, CONF, IDNT, ATHN, ATHZ, SESS, INPV, ERRH, CRYP, BUSL, CLNT, APIT.
  (La bannière affichait à tort « 91 familles » — corrigé en 1.1.0 : 12 familles · 107 modules.)
- La couverture de **détection** est large : XSS (reflété/stocké/DOM), SQLi (MySQL/PostgreSQL/MSSQL/NoSQL), LDAP/XPath/XML/SSI/IMAP-SMTP, Code/Command Injection, LFI, SSTI, SSRF, HTTP smuggling (basique), Host Header, CSRF, clickjacking, WebSockets, CORS, CSP, subdomain takeover, cloud storage, padding oracle, TLS faible, IDOR, privilege escalation, etc.
- **Add-ons récents (1.0 → 1.1)** : audit API (OpenAPI/GraphQL/JWT), front vulnérable + secrets, takeover/CORS/surveillance, pollution de prototype, empoisonnement de cache, surface de désérialisation, mass assignment, **clés SSH exposées**, **audit de dépôts GitHub**, **communication avec les ports**, **anonymat multi-modes** (Tor/proxy/SSH/chaîne + cohérence pays), **historique des échanges**, **mise à jour automatique**.

**Conclusion :** WOMA *détecte* déjà beaucoup. Le saut de performance se joue sur (a) la **profondeur d'exploitation** (passer de « signalé » à « confirmé/exploité »), (b) des **classes d'attaque modernes hors WSTG v4.2**, et (c) des **fonctionnalités d'outil** (crawl JS, scan authentifié multi-rôles, fuzzing, CI/CD).

---

## 2. Priorité 1 — Profondeur d'exploitation (le plus fort levier)

Transformer les modules de détection en confirmation/exploitation contrôlée (PoC non destructif).

| Thème | Aujourd'hui | À ajouter |
|---|---|---|
| **SSRF** | détection (WSTG-INPV-19) | exploitation **métadonnées cloud** (AWS/GCP/Azure/Alibaba `169.254.169.254`), schémas `gopher://`/`dict://`/`file://`, **DNS rebinding**, SSRF aveugle via OOB |
| **SSTI** | détection (WSTG-INPV-18) | **confirmation par moteur** (Jinja2, Twig, Freemarker, Velocity, ERB, Smarty) avec PoC d'évaluation, chemin vers RCE démontré sans l'exécuter |
| **XXE** | XML Injection (WSTG-INPV-07) | **XXE aveugle/OOB** via DTD externe, lecture de fichiers locaux, SSRF via XXE, XXE sur flux JSON→XML |
| **Désérialisation** | surface (signatures) | **chaînes de gadgets** Java (ysoserial), PHP (POP chains), .NET, Python pickle — PoC d'exécution contrôlée, opt-in |
| **Pollution de prototype** | détection côté client | **gadgets serveur (Node)** menant à RCE/XSS, détection de sink |
| **HTTP Request Smuggling** | basique (WSTG-INPV-15) | **différentiel réel** CL.TE / TE.CL / TE.TE, **downgrade HTTP/2**, confirmation par désynchronisation |
| **JWT** | faiblesses de base | **alg confusion RS256→HS256**, injection **`jku`/`x5u`/`kid`/`jwk`**, clé publique récupérée → forge |

---

## 3. Priorité 2 — Classes d'attaque modernes (hors WSTG v4.2)

| Classe | Pourquoi | Note |
|---|---|---|
| **Web Cache Deception** | distincte de l'empoisonnement de cache déjà présent | chemins `/account/foo.css` servis en cache |
| **Open Redirect serveur** | seul le redirect **client** (WSTG-CLNT-04) est couvert | paramètres `?next=`, `?url=`, `?return=` |
| **CRLF / Response Splitting** | approfondir | injection d'en-têtes, Set-Cookie |
| **Password reset poisoning** | très répandu | Host header → lien de reset empoisonné |
| **Race conditions (TOCTOU)** | limites métier, double-dépense | **single-packet attack** (HTTP/2) |
| **OAuth/OIDC & SAML** | flux d'authentification modernes | `redirect_uri`, `state`/PKCE, fuite de token ; SAML : **signature wrapping**, XXE |
| **File upload → exploitation** | web shell, polyglotes | types réels, double extension, traversée, contournement MIME |
| **CSP bypass analyzer** | évaluer la vraie robustesse | `unsafe-inline`, nonce rejouable, gadgets JSONP, domaines permissifs |
| **Dépendances / SCA** | dette de sécurité fréquente | `package.json`, `composer.json`, `requirements.txt` → CVE connues |
| **2FA/MFA bypass & brute force orchestré** | ATHN approfondi | OTP, verrouillage, rate-limit réel |

---

## 4. Priorité 3 — Fonctionnalités d'outil (performance & entreprise)

- **Scan authentifié multi-rôles** : rejouer chaque endpoint avec 2+ rôles et **détecter automatiquement BOLA/BFLA** (accès croisé) — grand gain sur les API.
- **Crawler JS moderne** (headless, déjà Playwright en partie) : découverte profonde des routes et **endpoints d'API** non liés.
- **Moteur de fuzzing** paramétrable (wordlists, points d'injection, mutation) — base d'un futur moteur de templates façon Nuclei.
- **Moteur de templates communautaires** (YAML) : signatures de vulnérabilités maintenables sans toucher au cœur.
- **Enregistreur de connexion** (login recorder) pour les parcours multi-étapes et OAuth.
- **Mode passif / proxy d'interception** : auditer en naviguant, sans scan actif.
- **Intégration CI/CD** : CLI headless, sortie **SARIF/JSON**, codes de sortie, seuils de blocage.
- **Rapports** : **diff entre deux scans**, tendances dans le temps, résumé exécutif, export vers ticketing.
- **Détection active vs passive** réglable, et **moteur anti-faux-positifs** renforcé (replay/confirmation systématique).
- **Services réseau → CVE** : enrichir le scan de ports (version → CVE) façon scripts NSE.

---

## 5. Suggestions de versionnage

- **1.2** : Priorité 1 partielle (SSRF cloud + SSTI confirmation + JWT avancé) — gros impact, risque maîtrisé.
- **1.3** : Classes modernes P2 (Open redirect serveur, Web Cache Deception, password reset poisoning, SCA).
- **2.0** : Scan authentifié multi-rôles (BOLA/BFLA auto), moteur de templates, CI/CD + SARIF — repositionne WOMA comme scanner d'entreprise.

---

## 6. Garde-fous (inchangés)

- Exploitation **opt-in** et **non destructive** par défaut ; PoC démontrés, jamais d'action dommageable.
- Tout le trafic via l'**anonymat actif** ; audits **autorisés uniquement**.
- Pas de nouvelle dépendance sans justification ; éviter la dette technique ; penser scalabilité.
- Chaque ajout : tests réels, doc site + `guide.html`, entrée `evolution.md`.
