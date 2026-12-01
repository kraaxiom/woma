# core/file_doss_inspector.py
"""
WOMA File/Folder Inspector — audits ciblés d'une ressource précise
===================================================================
Commandes terminal :  kra file -p/-s [-p -s] <url>
                       kra doss -p/-s [-p -s] <url-dossier>

Contrairement à `kra run` (91 familles sur tout le site) ou `kra repertory`
(cartographie complète), ces commandes ciblent UNE ressource EXACTE donnée
par l'opérateur et répondent en quelques secondes :

  -p (permissions)  → inférence HTTP pure (aucun accès filesystem à la
                       cible, WOMA est un outil boîte noire) : méthodes
                       HTTP autorisées (OPTIONS), listing de dossier actif
                       (autoindex), sémantique du statut d'accès (200/401/
                       403/500), fichiers de sauvegarde adjacents lisibles
                       (.bak, ~, .old...).
  -s (vulnérabilités) → vérifications ciblées rapides : headers de
                       sécurité, méthodes HTTP dangereuses (PUT/DELETE/
                       TRACE), divulgation de code source, fichiers de
                       sauvegarde, injection sur les paramètres PRÉSENTS
                       dans l'URL fournie (XSS réfléchi / SQLi / LFI).

Quand -p ET -s sont demandés ensemble, la sonde de base (fetch, OPTIONS,
baseline anti-faux-positif, backups) n'est faite qu'UNE fois et partagée
entre les deux résultats — pas de doublon de requêtes vers la cible.

Aucune méthode destructive (PUT/DELETE) n'est réellement exécutée contre
la cible : seule leur PRÉSENCE dans l'en-tête `Allow` (OPTIONS) est
rapportée, à charge de l'opérateur de vérifier manuellement (voir
`manual_check` dans chaque finding) — même philosophie que le reste de
WOMA (aucun résultat inventé, voir SiteMapper.verify_paths).

⚠️  Usage autorisé uniquement (cible vous appartenant ou autorisée).
"""

import re
import asyncio
import random
import string
import hashlib
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, urljoin, parse_qsl, urlencode, urlunparse

from utils.logger import get_logger
from core.mapper import SiteMapper

# Méthodes HTTP considérées dangereuses si activées sur une ressource
_DANGEROUS_METHODS = {'PUT', 'DELETE', 'CONNECT'}

# Variantes de sauvegarde/backup courantes testées à côté d'un fichier
# (AJOUTÉES après l'extension d'origine : contact.php -> contact.php.bak)
_BACKUP_SUFFIXES = [
    '.bak', '~', '.old', '.orig', '.save', '.swp', '.copy', '.tmp',
    '.txt', '.zip', '.rar', '.tar.gz', '.1', '.php.bak', '.php~', '.php.old',
]

# Variantes qui REMPLACENT l'extension d'origine plutôt que de l'étendre
# (contact.php -> contact.txt) — technique de fuite très courante (renommage
# manuel d'un fichier en .txt pour le consulter/servir comme texte brut,
# plutôt qu'un vrai outil de sauvegarde qui produit du .bak/.old).
_EXTENSION_REPLACEMENTS = ['.txt', '.bak', '.old', '.orig', '.save', '.copy']
_EXT_RE = re.compile(r'^(.*)\.[a-zA-Z0-9]{1,8}$')

# Headers de sécurité recommandés (mêmes que modules/conf/conf_01.py)
_SECURITY_HEADERS = {
    'strict-transport-security': "HSTS absent : le trafic peut être rétrogradé en HTTP",
    'x-frame-options': "Absence de protection anti-clickjacking",
    'x-content-type-options': "Absence de protection anti MIME-sniffing",
    'content-security-policy': "Aucune Content-Security-Policy définie",
    'referrer-policy': "Politique de Referrer non définie",
}

_SQLI_ERROR_SIGNS = [
    r'sql syntax', r'mysql_fetch', r'ORA-\d{5}', r'PostgreSQL.*ERROR',
    r'SQLSTATE\[', r'Unclosed quotation mark', r'pg_query\(\)',
    r'Warning: mysqli?_', r'you have an error in your sql syntax',
]

_LFI_SIGNS = [
    r'root:.*:0:0:', r'\[boot loader\]', r'daemon:.*:/usr/sbin', r'for 16-bit app support',
]

_ERROR_DISCLOSURE_SIGNS = [
    r'Fatal error:', r'Warning:.*on line \d+', r'Traceback \(most recent call last\)',
    r'Exception in thread', r'at System\.', r'Microsoft OLE DB Provider',
]

# Signatures de code source NON exécuté (fuite via mauvaise config : extension
# non traitée par le moteur applicatif, backup servi tel quel, etc.)
_SOURCE_CODE_SIGNS = re.compile(
    r'<\?php|<\?=|<%[@=]?|^#!/usr/bin/env|^import\s+\w|^from\s+\w+\s+import|^package\s+\w',
    re.MULTILINE,
)

# ── kra file/doss point : fichiers et dossiers « point » (cachés) ──────
# Fichiers point courants à tester DIRECTEMENT (contenu inspecté ensuite) —
# liste basée sur les vecteurs de fuite réels/documentés (OWASP, pentest
# courant), pas une liste inventée.
_DOTFILES = [
    '.env', '.env.local', '.env.production', '.env.example',
    '.htaccess', '.htpasswd', '.htaccess.bak',
    '.gitignore', '.dockerignore', '.npmrc', '.editorconfig',
    '.DS_Store', '.bash_history', '.bashrc', '.zsh_history',
    '.git/HEAD', '.git/config', '.git/index',
    '.svn/entries', '.svn/wc.db',
    '.ssh/id_rsa', '.ssh/authorized_keys', '.ssh/config',
    '.aws/credentials', '.aws/config',
    '.npmrc', '.pypirc', '.netrc',
    '.well-known/security.txt',
]

# Dossiers point courants à tester (existence + listing) — la présence de
# .git/ ou .svn/ à la racine est en soi une fuite critique (repo complet
# reconstructible), indépendamment du contenu d'un fichier particulier.
_DOTDIRS = ['.git/', '.svn/', '.hg/', '.vscode/', '.idea/', '.aws/', '.ssh/', '.well-known/']

# Contenu qui, s'il apparaît dans un fichier point trouvé, suggère une fuite
# de secret exploitable (mêmes familles de motifs que core/ssh_client.py::
# _SECRET_PATTERNS, dupliqués ici pour garder file_doss_inspector.py
# indépendant du module SSH white-box — même heuristique, pas un vrai SAST).
_DOTFILE_SECRET_SIGNS = [
    (r'AKIA[0-9A-Z]{16}', "Clé AWS Access Key ID en clair"),
    (r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', "Clé privée en clair"),
    (r'(?i)(db_)?passw(or)?d\s*=\s*\S+', "Mot de passe en clair"),
    (r'(?i)api[_-]?key\s*=\s*\S+', "Clé API en clair"),
    (r'(?i)secret[_-]?key\s*=\s*\S+', "Secret en clair"),
    (r'ref:\s*refs/heads/', "Référence Git valide (dépôt reconstructible)"),
]


def _sig(text: str) -> Tuple[int, str]:
    """Empreinte robuste d'un corps de réponse (longueur + hash normalisé)."""
    t = text or ''
    norm = re.sub(r'\d+', '', t)
    return (len(t), hashlib.md5(norm.encode('utf-8', 'ignore')).hexdigest())


def _finding(severity: str, name: str, url: str, evidence: str = '',
             solution: str = '', category: str = '', manual_check: Optional[str] = None) -> Dict:
    return {
        'severity': severity, 'name': name, 'url': url,
        'evidence': evidence, 'solution': solution, 'category': category,
        'manual_check': manual_check,
    }


class ResourceInspector:
    """Audite UNE ressource (fichier ou dossier) : permissions HTTP + vulnérabilités ciblées."""

    def __init__(self, http, logger=None):
        self.http = http
        self.logger = logger or get_logger().getChild('ResourceInspector')

    # ── utilitaires communs ────────────────────────────────────────

    async def _fetch(self, url: str) -> Tuple[str, int, Dict]:
        try:
            text, status, headers = await self.http.get(url)
            return text or '', status, headers or {}
        except Exception as e:
            self.logger.debug(f"GET {url}: {e}")
            return '', 0, {}

    async def _sibling_baseline(self, url: str) -> Tuple[int, Tuple[int, str]]:
        """Requête sur un nom aléatoire dans le même dossier — sert à distinguer
        une VRAIE ressource d'un soft-404/catch-all (même logique que SiteMapper)."""
        parsed = urlparse(url)
        parent = parsed.path.rsplit('/', 1)[0] + '/'
        rand = 'woma' + ''.join(random.choices(string.ascii_lowercase, k=10))
        probe = urljoin(f"{parsed.scheme}://{parsed.netloc}", parent + rand)
        text, status, _ = await self._fetch(probe)
        return status, _sig(text)

    def _exists(self, status: int, text: str, baseline: Tuple[int, Tuple[int, str]]) -> bool:
        """Vrai si la réponse se distingue de l'empreinte locale (= ressource
        réelle), faux si elle y ressemble (= faux positif). Un candidat qui
        redirige/401/403 ne compte QUE si le voisin aléatoire (baseline) ne
        fait PAS la même chose — sinon c'est juste un comportement global du
        site (redirection générique, mur d'authentification) et non une
        ressource distincte. Même logique que SiteMapper._differs()."""
        b_status, b_sig = baseline
        if status in (301, 302, 307, 308):
            return b_status not in (301, 302, 307, 308)
        if status in (401, 403):
            return b_status not in (401, 403)
        if status != 200:
            return False
        if b_status != 200:
            return True
        sig = _sig(text)
        if sig[1] == b_sig[1]:
            return False
        if abs(sig[0] - b_sig[0]) <= max(64, int(b_sig[0] * 0.02)):
            return False
        return True

    async def _probe_methods(self, url: str) -> Dict:
        """Énumère les méthodes HTTP annoncées par le serveur (OPTIONS) — ne
        JOUE aucune méthode destructive, se contente de lire l'en-tête Allow.
        OPTIONS et TRACE sont indépendantes : lancées en parallèle."""
        allowed: List[str] = []
        trace_reflects = False

        async def _do_options():
            nonlocal allowed
            try:
                _, _status, headers = await self.http.options(url)
                allow = headers.get('Allow') or headers.get('allow') \
                    or headers.get('Access-Control-Allow-Methods', '')
                if allow:
                    allowed = sorted({m.strip().upper() for m in allow.split(',') if m.strip()})
            except Exception as e:
                self.logger.debug(f"OPTIONS {url}: {e}")

        async def _do_trace():
            # TRACE : test XST (Cross-Site Tracing) — requête inoffensive (réflexion pure)
            nonlocal trace_reflects
            try:
                text, status, _ = await self.http.request('TRACE', url)
                trace_reflects = (status == 200 and len(text) > 0)
            except Exception:
                pass

        await asyncio.gather(_do_options(), _do_trace())
        dangerous = sorted(set(allowed) & _DANGEROUS_METHODS)
        return {'allowed': allowed, 'dangerous': dangerous, 'trace_reflects': trace_reflects}

    async def _probe_backups(self, url: str, baseline: Tuple[int, Tuple[int, str]]) -> List[Dict]:
        """Teste les variantes de sauvegarde adjacentes au fichier (fuite de code source),
        toutes en parallèle (indépendantes les unes des autres). Deux familles de variantes :
          - SUFFIXE ajouté après l'extension d'origine (contact.php -> contact.php.bak) ;
          - EXTENSION REMPLACÉE (contact.php -> contact.txt) — technique de fuite tout aussi
            courante (renommage manuel en .txt pour consultation, plutôt qu'un vrai outil de
            sauvegarde qui produit du .bak/.old).
        Les chemins candidats sont construits sur le CHEMIN, pas l'URL brute — sinon sur une
        URL avec querystring (?id=1) on obtiendrait ?id=1.bak, qui n'est qu'une variation du
        paramètre 'id' et non une ressource distincte (faux positif)."""
        parsed = urlparse(url)
        base_path = parsed.path.rstrip('/')

        candidate_paths = {base_path + suf for suf in _BACKUP_SUFFIXES}
        m = _EXT_RE.match(base_path)
        if m:
            stem = m.group(1)
            candidate_paths.update(stem + ext for ext in _EXTENSION_REPLACEMENTS)
        candidate_paths.discard(base_path)  # ne jamais reproposer l'URL d'origine elle-même

        async def probe_one(path: str) -> Optional[Dict]:
            candidate = urlunparse(parsed._replace(path=path, query=''))
            text, status, _ = await self._fetch(candidate)
            if status and self._exists(status, text, baseline):
                return {'url': candidate, 'status': status}
            return None

        results = await asyncio.gather(*[probe_one(p) for p in candidate_paths])
        return [r for r in results if r]

    # ── sonde partagée (1 seul aller-retour réseau même si -p ET -s) ─

    async def _probe(self, url: str, is_dir: bool) -> Dict:
        """Rassemble toutes les données de base nécessaires à -p ET -s en un
        seul passage réseau : fetch, baseline anti-faux-positif et méthodes
        HTTP en parallèle, puis fichiers de sauvegarde adjacents (qui ont
        besoin de la baseline pour filtrer les faux positifs)."""
        (text, status, headers), baseline, methods = await asyncio.gather(
            self._fetch(url), self._sibling_baseline(url), self._probe_methods(url),
        )
        backups = [] if is_dir else await self._probe_backups(url, baseline)
        return {
            'text': text, 'status': status, 'headers': headers,
            'baseline': baseline, 'methods': methods, 'backups': backups,
        }

    # ── -p : PERMISSIONS ────────────────────────────────────────────

    def _permission_result(self, url: str, is_dir: bool, probe: Dict) -> Dict:
        status, text, methods = probe['status'], probe['text'], probe['methods']
        listing_enabled = is_dir and SiteMapper._is_autoindex(text)

        if status == 401:
            status_label = "authentification requise (401)"
        elif status == 403:
            status_label = "accès refusé (403 — protégé)"
        elif status == 200:
            status_label = "accessible (200)"
        elif status in (301, 302, 307, 308):
            status_label = f"redirection ({status})"
        elif status == 0:
            status_label = "injoignable"
        elif status >= 500:
            status_label = f"erreur serveur ({status})"
        else:
            status_label = f"introuvable ({status})"

        findings = []
        if methods['dangerous']:
            findings.append(_finding(
                'high', "Méthode(s) HTTP dangereuse(s) activée(s)", url,
                evidence=f"Allow: {', '.join(methods['allowed'])}",
                solution="Désactiver PUT/DELETE/CONNECT au niveau du serveur/vhost sauf besoin explicite",
                category='dangerous_method',
                manual_check=f"curl -X OPTIONS -i '{url}'   # vérifier l'en-tête Allow",
            ))
        if methods['trace_reflects']:
            findings.append(_finding(
                'medium', "Cross-Site Tracing (XST) possible — méthode TRACE active", url,
                evidence="La méthode TRACE renvoie la requête telle quelle",
                solution="Désactiver la méthode TRACE sur le serveur web",
                category='xst',
                manual_check=f"curl -X TRACE -i '{url}'",
            ))
        if listing_enabled:
            findings.append(_finding(
                'medium', "Listing de répertoire actif (autoindex)", url,
                evidence="La réponse est un index automatique du dossier",
                solution="Désactiver l'autoindex (Options -Indexes sous Apache) ou ajouter un index.php/html",
                category='directory_listing',
            ))
        if status == 200 and not is_dir:
            findings.append(_finding(
                'info', "Fichier directement accessible", url,
                evidence=f"HTTP {status}", category='accessible',
            ))
        elif status in (401, 403):
            findings.append(_finding(
                'info', "Ressource protégée", url,
                evidence=f"HTTP {status}", category='protected',
            ))

        for b in probe['backups']:
            findings.append(_finding(
                'high', "Fichier de sauvegarde exposé", b['url'],
                evidence=f"HTTP {b['status']} — variante de {url}",
                solution="Supprimer les fichiers de sauvegarde/temporaires du webroot",
                category='backup_exposed',
                manual_check=f"curl -I '{b['url']}'",
            ))

        return {
            'url': url, 'status': status, 'status_label': status_label, 'is_dir': is_dir,
            'methods': methods, 'listing_enabled': listing_enabled,
            'backup_files': probe['backups'], 'findings': findings,
        }

    async def check_permissions(self, url: str, is_dir: bool = False, probe: Optional[Dict] = None) -> Dict:
        if probe is None:
            probe = await self._probe(url, is_dir)
        return self._permission_result(url, is_dir, probe)

    # ── -s : VULNÉRABILITÉS CIBLÉES ─────────────────────────────────

    def _security_headers_findings(self, url: str, headers: Dict) -> List[Dict]:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        missing = [h for h in _SECURITY_HEADERS if h not in lower_headers]
        findings = []
        if missing:
            findings.append(_finding(
                'low', "Headers de sécurité manquants", url,
                evidence=f"Absents : {', '.join(missing)}",
                solution="Ajouter les en-têtes manquants (HSTS, CSP, X-Frame-Options...)",
                category='missing_headers',
            ))
        server = lower_headers.get('server', '')
        powered = lower_headers.get('x-powered-by', '')
        if server or powered:
            findings.append(_finding(
                'info', "Divulgation de version serveur", url,
                evidence=f"Server: {server}  X-Powered-By: {powered}".strip(),
                solution="Masquer/neutraliser les bannières de version (Server, X-Powered-By)",
                category='info_disclosure',
            ))
        return findings

    async def _vulnerability_result(self, url: str, probe: Dict) -> Dict:
        text, status, headers, methods = probe['text'], probe['status'], probe['headers'], probe['methods']
        findings: List[Dict] = []

        findings.extend(self._security_headers_findings(url, headers))

        if methods['dangerous']:
            findings.append(_finding(
                'high', "Méthode(s) HTTP dangereuse(s) activée(s)", url,
                evidence=f"Allow: {', '.join(methods['allowed'])}",
                solution="Désactiver PUT/DELETE/CONNECT au niveau du serveur/vhost",
                category='dangerous_method',
            ))

        for pat in _ERROR_DISCLOSURE_SIGNS:
            if re.search(pat, text, re.IGNORECASE):
                findings.append(_finding(
                    'medium', "Divulgation d'erreur serveur (stack trace)", url,
                    evidence=f"Motif détecté : {pat}",
                    solution="Désactiver l'affichage des erreurs en production (display_errors=Off, DEBUG=False)",
                    category='error_disclosure',
                ))
                break

        # Fichiers de sauvegarde / divulgation de code source (réutilise la
        # sonde -p, un fetch de contenu supplémentaire par fichier trouvé pour
        # déterminer si c'est du code source brut — tous en parallèle)
        async def _classify_backup(b: Dict) -> Dict:
            btext, bstatus, _ = await self._fetch(b['url'])
            is_source = bool(re.search(r'<\?php|<%[@=]?|import\s+\w+;', btext[:2000]))
            return _finding(
                'critical' if is_source else 'high',
                "Divulgation de code source" if is_source else "Fichier de sauvegarde exposé",
                b['url'],
                evidence=f"HTTP {b['status']}" + (" — code source brut renvoyé" if is_source else ""),
                solution="Supprimer les fichiers de sauvegarde/temporaires du webroot",
                category='source_disclosure' if is_source else 'backup_exposed',
                manual_check=f"curl -s '{b['url']}' | head -c 300",
            )

        if probe['backups']:
            findings.extend(await asyncio.gather(*[_classify_backup(b) for b in probe['backups']]))

        # Injection ciblée sur les paramètres RÉELLEMENT présents dans l'URL
        findings.extend(await self._probe_injection(url))

        return {'url': url, 'status': status, 'findings': findings}

    async def check_vulnerabilities(self, url: str, probe: Optional[Dict] = None) -> Dict:
        if probe is None:
            probe = await self._probe(url, is_dir=False)
        return await self._vulnerability_result(url, probe)

    # ── -c : EXTRACTION DE CONTENU COMPLET ──────────────────────────
    # Objectif : renvoyer le corps de réponse EXACT, en entier, jamais tronqué
    # — que ce soit du HTML/JS statique ou la sortie d'un script serveur.
    # Honnêteté obligatoire : une requête HTTP normale sur un .php/.py/.jsp
    # EXÉCUTÉ renvoie sa SORTIE (ce que le script affiche), jamais son code
    # source — WOMA le dit clairement plutôt que de laisser croire le
    # contraire. Si une variante de sauvegarde (déjà sondée par -p/-s,
    # core/file_doss_inspector.py::_probe_backups) expose la vraie source
    # brute, elle est proposée en plus, elle aussi affichée en entier.

    async def _content_result(self, url: str, probe: Dict) -> Dict:
        text, status, headers = probe['text'], probe['status'], probe['headers']
        content_type = headers.get('Content-Type') or headers.get('content-type', '')
        is_source = bool(_SOURCE_CODE_SIGNS.search(text[:5000]))

        result: Dict = {
            'url': url, 'status': status, 'content_type': content_type,
            'content': text, 'content_length': len(text),
            'is_source_code': is_source,
            'note': (
                "Le serveur a renvoyé du code source BRUT (non exécuté) — probable mauvaise "
                "configuration de l'extension (le moteur applicatif ne l'a pas interprétée)."
                if is_source else
                "Contenu exact renvoyé par le serveur. Pour un fichier normalement exécuté "
                "(.php/.py/.jsp/...), ceci est la SORTIE du script, PAS son code source — "
                "voir `backup_source` ci-dessous si une variante de sauvegarde expose la "
                "source brute."
            ),
            'backup_source': None,
        }

        if not probe['backups']:
            return result

        async def _fetch_backup(b: Dict) -> Dict:
            btext, bstatus, _ = await self._fetch(b['url'])
            return {
                'url': b['url'], 'status': bstatus, 'content': btext,
                'content_length': len(btext),
                'is_source_code': bool(_SOURCE_CODE_SIGNS.search(btext[:5000])),
            }

        backup_contents = await asyncio.gather(*[_fetch_backup(b) for b in probe['backups']])
        # Priorité à une variante qui expose VRAIMENT du code source non exécuté ;
        # à défaut, la première variante de sauvegarde trouvée (toujours utile).
        best = next((b for b in backup_contents if b['is_source_code']), backup_contents[0])
        result['backup_source'] = best
        return result

    async def extract_content(self, url: str, probe: Optional[Dict] = None) -> Dict:
        if probe is None:
            probe = await self._probe(url, is_dir=False)
        return await self._content_result(url, probe)

    # ── kra file/doss point : découverte + contenu des fichiers/dossiers cachés ──
    # Contrairement à -p/-s/-c (une ressource EXACTE déjà connue), ceci
    # DÉCOUVRE des fichiers/dossiers point à partir d'un dictionnaire de
    # vecteurs réels (.env, .git/, .htaccess...) — même logique anti-faux-
    # positif (_sibling_baseline/_exists) que le reste du module.

    async def scan_dotfiles(self, base_url: str) -> Dict:
        if not base_url.endswith('/'):
            base_url += '/'
        baseline = await self._sibling_baseline(base_url)

        found_files: List[Dict] = []
        findings: List[Dict] = []

        async def probe_file(rel: str) -> None:
            url = urljoin(base_url, rel)
            text, status, headers = await self._fetch(url)
            if not (status and self._exists(status, text, baseline)):
                return
            leaks = [label for pattern, label in _DOTFILE_SECRET_SIGNS if re.search(pattern, text[:20000])]
            entry = {'path': rel, 'url': url, 'status': status, 'content': text,
                      'content_length': len(text), 'leaks': leaks}
            found_files.append(entry)
            severity = 'critical' if leaks else 'high'
            findings.append(_finding(
                severity, f"Fichier caché exposé : {rel}", url,
                evidence=f"HTTP {status}" + (f" — {', '.join(leaks)}" if leaks else ''),
                solution="Bloquer l'accès aux fichiers/dossiers commençant par un point via la "
                         "configuration du serveur (ex. `<FilesMatch \"^\\.\">` sous Apache, "
                         "`location ~ /\\.` sous nginx) ; ne jamais les servir depuis le webroot",
                category='dotfile_exposed' if not leaks else 'source_disclosure',
                manual_check=f"curl -s '{url}' | head -c 300   # NE PAS coller le contenu dans un rapport partagé si un secret apparaît",
            ))

        async def probe_dir(rel: str) -> None:
            url = urljoin(base_url, rel)
            text, status, headers = await self._fetch(url)
            if not (status and self._exists(status, text, baseline)):
                return
            listing = SiteMapper._is_autoindex(text)
            found_files.append({'path': rel, 'url': url, 'status': status,
                                 'content': text if listing else '', 'content_length': len(text),
                                 'is_dir': True, 'listing_enabled': listing, 'leaks': []})
            findings.append(_finding(
                'critical', f"Dossier caché exposé : {rel}", url,
                evidence=f"HTTP {status}" + (" — listing de répertoire actif" if listing else ""),
                solution="Bloquer l'accès à ce dossier via la configuration du serveur ; le "
                         "supprimer du webroot si non nécessaire en production",
                category='source_disclosure' if rel in ('.git/', '.svn/', '.hg/') else 'dotfile_exposed',
                manual_check=f"curl -s '{url}'   # confirmer ; pour .git/ : git-dumper ou `kra recon --git`",
            ))

        await asyncio.gather(
            *[probe_file(p) for p in _DOTFILES],
            *[probe_dir(p) for p in _DOTDIRS],
        )

        if not found_files:
            findings.append(_finding(
                'info', "Aucun fichier/dossier caché courant détecté", base_url,
                evidence=f"{len(_DOTFILES) + len(_DOTDIRS)} chemins testés (.env, .git/, .htaccess...)",
                category='dotfile_none_found',
            ))

        return {'base_url': base_url, 'found': found_files, 'findings': findings}

    async def _probe_injection(self, url: str) -> List[Dict]:
        parsed = urlparse(url)
        params = parse_qsl(parsed.query, keep_blank_values=True)
        if not params:
            return []

        marker = 'woma' + ''.join(random.choices(string.ascii_lowercase, k=6))

        def build_url(name: str, value: str) -> str:
            new_qs = urlencode([(k, value if k == name else v) for k, v in params])
            return urlunparse(parsed._replace(query=new_qs))

        async def test_xss(name: str, orig_value: str) -> Optional[Dict]:
            xss_payload = f'<{marker}>'
            xss_url = build_url(name, orig_value + xss_payload)
            text, status, _ = await self._fetch(xss_url)
            if xss_payload in text:
                return _finding(
                    'high', f"XSS réfléchi potentiel sur le paramètre « {name} »", xss_url,
                    evidence=f"Le payload « {xss_payload} » est réfléchi tel quel dans la réponse",
                    solution="Encoder/échapper systématiquement les entrées utilisateur en sortie HTML",
                    category='xss',
                    manual_check=f"curl -s '{xss_url}' | grep -F '{xss_payload}'",
                )
            return None

        async def test_sqli(name: str, orig_value: str) -> Optional[Dict]:
            sqli_url = build_url(name, orig_value + "'")
            text, _, _ = await self._fetch(sqli_url)
            if any(re.search(p, text, re.IGNORECASE) for p in _SQLI_ERROR_SIGNS):
                return _finding(
                    'critical', f"Injection SQL potentielle sur le paramètre « {name} »", sqli_url,
                    evidence="Une erreur SQL est renvoyée après injection d'un guillemet simple",
                    solution="Utiliser des requêtes préparées (paramètres liés), jamais de concaténation SQL",
                    category='sqli',
                    manual_check=f"curl -s \"{sqli_url}\" | grep -iE 'sql syntax|mysql_fetch|sqlstate'",
                )
            return None

        async def test_lfi(name: str, orig_value: str) -> Optional[Dict]:
            lfi_url = build_url(name, '../../../../etc/passwd')
            text, _, _ = await self._fetch(lfi_url)
            if any(re.search(p, text, re.IGNORECASE) for p in _LFI_SIGNS):
                return _finding(
                    'critical', f"Local File Inclusion potentielle sur le paramètre « {name} »", lfi_url,
                    evidence="Le contenu d'un fichier système apparaît dans la réponse",
                    solution="Valider/whitelister les chemins de fichiers, ne jamais construire un chemin depuis une entrée utilisateur",
                    category='lfi',
                    manual_check=f"curl -s \"{lfi_url}\" | grep -i 'root:'",
                )
            return None

        # Bornée à 5 paramètres, mais toutes les sondes tournent en parallèle
        # (indépendantes) — c'est ce qui garde la commande rapide.
        tasks = []
        for name, orig_value in params[:5]:
            tasks += [test_xss(name, orig_value), test_sqli(name, orig_value), test_lfi(name, orig_value)]
        results = await asyncio.gather(*tasks)
        return [r for r in results if r]

    # ── un seul point d'entrée pour -p / -s / -p -s (partage la sonde) ──

    async def inspect(self, url: str, want_perm: bool, want_vuln: bool, is_dir: bool = False,
                       want_content: bool = False) -> Dict:
        result: Dict = {}
        if not (want_perm or want_vuln or want_content):
            return result
        probe = await self._probe(url, is_dir)
        if want_perm:
            result['permissions'] = self._permission_result(url, is_dir, probe)
        if want_vuln:
            result['vulnerabilities'] = await self._vulnerability_result(url, probe)
        if want_content and not is_dir:
            result['content'] = await self._content_result(url, probe)
        return result

    # ── kra doss : énumération 1-niveau des enfants directs ─────────

    async def list_children(self, folder_url: str, max_requests: int = 800) -> List[Dict]:
        """
        Liste les fichiers/sous-dossiers DIRECTS d'un dossier (1 niveau, pas de
        récursion complète) en réutilisant le moteur de SiteMapper — même
        détection (liens réels + robots/sitemap + dictionnaire + anti-faux-
        positifs) que `kra repertory`, mais bornée à CE dossier :

          1. Lit la page du dossier elle-même et en extrait les liens RÉELS
             (<a href>, <script src>, CSS url()...) — indispensable pour
             trouver des fichiers aux noms non devinables (ex: brochure.pdf,
             team.php) que le dictionnaire seul ne trouve JAMAIS. C'est
             l'équivalent, borné à 1 page, du crawl() de `kra repertory`.
          2. robots.txt / sitemap.xml (chemins divulgués sous ce dossier).
          3. Brute-force par dictionnaire (statique + mots dynamiques extraits
             à l'étape 1) + autoindex, via SiteMapper._explore_dir.
        """
        if not folder_url.endswith('/'):
            folder_url += '/'
        parsed = urlparse(folder_url)
        mapper = SiteMapper(self.http, self.logger.getChild('doss'))
        mapper.netloc = parsed.netloc
        mapper.base = f"{parsed.scheme}://{parsed.netloc}"
        root = parsed.path

        await mapper._establish_404()

        # 1. Liens réels présents sur la page du dossier (comme le crawl de kra repertory)
        text, status, headers = await mapper._request(folder_url)
        if status and status < 400:
            mapper._record(root, status)
            if 'html' in headers.get('Content-Type', '').lower() or text.lstrip().startswith('<'):
                mapper._collect_words(text)          # alimente le dictionnaire dynamique
                for link in mapper._extract_links(text, folder_url):
                    lp = mapper._to_path(link)
                    if lp:
                        mapper._record(lp)

        # 2. robots.txt / sitemap.xml — filtré au dossier lors de la construction ci-dessous
        await mapper.parse_robots_sitemap()

        # 3. Brute-force du dossier (dictionnaire statique + mots dynamiques de l'étape 1)
        sem = asyncio.Semaphore(20)
        await mapper._explore_dir(root, sem, max_requests)

        children = []
        for p in sorted(mapper.paths):
            if p == root or not p.startswith(root):
                continue
            rest = p[len(root):]
            # ne garder que les enfants DIRECTS (pas de '/' interne sauf le slash final d'un sous-dossier)
            if rest.count('/') > 1 or (rest.count('/') == 1 and not rest.endswith('/')):
                continue
            children.append({
                'path': p,
                'url': urljoin(mapper.base, p),
                'is_dir': p.endswith('/'),
            })
        return children


class InspectorEngine:
    """Façade pour lancer un audit fichier/dossier (utilise le client HTTP anonymisé)."""

    def __init__(self, config: Dict):
        self.config = config
        self.logger = get_logger().getChild('InspectorEngine')

    async def run_file(self, url: str, options: Dict) -> Dict:
        from core.secure_http_client import SecureHTTPClient
        http = SecureHTTPClient(self.config)
        try:
            inspector = ResourceInspector(http, self.logger.getChild('file'))
            want_perm = bool(options.get('perm'))
            want_vuln = bool(options.get('vuln'))
            want_content = bool(options.get('content'))
            modes = [m for flag, m in ((want_perm, 'permissions'), (want_vuln, 'vulnérabilités'),
                                        (want_content, 'contenu complet')) if flag]
            self.logger.info(f"🔎 Audit fichier ({' + '.join(modes)}) : {url}")
            result = {'url': url, 'type': 'file'}
            result.update(await inspector.inspect(url, want_perm, want_vuln, is_dir=False, want_content=want_content))
            self.logger.info("[OK] Audit fichier terminé")
            return result
        finally:
            await http.close()

    async def run_folder(self, url: str, options: Dict) -> Dict:
        from core.secure_http_client import SecureHTTPClient
        http = SecureHTTPClient(self.config)
        try:
            inspector = ResourceInspector(http, self.logger.getChild('doss'))
            want_perm = bool(options.get('perm'))
            want_vuln = bool(options.get('vuln'))
            if not url.endswith('/'):
                url += '/'

            self.logger.info(f"🔎 Audit dossier ({'permissions' if want_perm else ''}"
                              f"{' + ' if want_perm and want_vuln else ''}"
                              f"{'vulnérabilités' if want_vuln else ''}) : {url}")
            result = {'url': url, 'type': 'folder'}
            result.update(await inspector.inspect(url, want_perm, want_vuln, is_dir=True))

            self.logger.info("📂 Énumération des fichiers/sous-dossiers directs...")
            children = await inspector.list_children(url)
            max_children = int(options.get('max_children', 15))

            async def _inspect_child(child: Dict) -> Dict:
                entry = {'path': child['path'], 'url': child['url'], 'is_dir': child['is_dir']}
                entry.update(await inspector.inspect(child['url'], want_perm, want_vuln, is_dir=child['is_dir']))
                return entry

            # Tous les enfants audités en parallèle — le débit réel est de toute
            # façon régulé par le semaphore/rate-limit de SecureHTTPClient.
            result['children'] = await asyncio.gather(*[_inspect_child(c) for c in children[:max_children]])
            result['children_total'] = len(children)
            result['children_truncated'] = len(children) > max_children

            self.logger.info(f"[OK] Audit dossier terminé — {len(children)} élément(s) trouvé(s)")
            return result
        finally:
            await http.close()

    async def run_dotfiles(self, base_url: str) -> Dict:
        """`kra file point` / `kra doss point` — découvre les fichiers/dossiers
        cachés (.env, .git/, .htaccess...) à partir de `base_url` et affiche
        le contenu complet de ceux trouvés."""
        from core.secure_http_client import SecureHTTPClient
        http = SecureHTTPClient(self.config)
        try:
            inspector = ResourceInspector(http, self.logger.getChild('point'))
            self.logger.info(f"🔎 Recherche de fichiers/dossiers cachés (point) sur {base_url}...")
            result = await inspector.scan_dotfiles(base_url)
            self.logger.info(f"[OK] Recherche terminée — {len(result['found'])} élément(s) caché(s) trouvé(s)")
            return result
        finally:
            await http.close()
