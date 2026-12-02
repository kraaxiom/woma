# core/mapper.py
"""
WOMA Site Mapper — Cartographie de l'architecture d'un site web
================================================================
Découvre l'arborescence complète d'un site (dossiers, sous-dossiers,
fichiers .php/.js/.html/.css/...) et la schématise sous forme d'arbre,
exactement comme l'arborescence d'un projet local.

Trois sources de découverte combinées pour ne rien manquer :
  1. CRAWLING   — suit tous les liens (href/src/action), extrait les
                  chemins du HTML, du CSS (url()) et du JavaScript.
  2. ROBOTS/SITEMAP — parse robots.txt et sitemap.xml (chemins divulgués).
  3. BRUTE-FORCE — teste un dictionnaire de dossiers/fichiers courants
                   (avec détection de faux 404) pour trouver les
                   ressources NON liées.

Commande terminal :  kra repertory <url> [--brute] [--depth N]

⚠️  Usage autorisé uniquement (cible vous appartenant ou autorisée).
"""

import asyncio
import re
import json
from datetime import datetime
from collections import deque
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urljoin, urldefrag

from utils.logger import get_logger
from config.paths import OUTPUT_DIR


# ─────────────────────────────────────────────────────────────────────
#  DICTIONNAIRE INTÉGRÉ (dossiers + fichiers courants)
# ─────────────────────────────────────────────────────────────────────

COMMON_DIRS = [
    'admin', 'administrator', 'login', 'dashboard', 'panel', 'cpanel',
    'api', 'app', 'apps', 'assets', 'static', 'public', 'private',
    'css', 'js', 'scripts', 'images', 'img', 'media', 'fonts',
    'uploads', 'upload', 'files', 'file', 'download', 'downloads',
    'includes', 'include', 'inc', 'lib', 'libs', 'vendor', 'core',
    'config', 'conf', 'settings', 'setup', 'install',
    'backup', 'backups', 'bak', 'old', 'new', 'tmp', 'temp', 'cache',
    'data', 'db', 'database', 'sql', 'logs', 'log',
    'test', 'tests', 'dev', 'demo', 'staging', 'src', 'source',
    'user', 'users', 'account', 'accounts', 'member', 'members', 'profile',
    'secure', 'auth', 'oauth', 'session', 'sessions',
    'wp-admin', 'wp-content', 'wp-includes', 'phpmyadmin', 'pma', 'adminer',
    'cgi-bin', 'webmail', 'mail', 'blog', 'forum', 'shop', 'store',
    'docs', 'doc', 'documentation', 'help', 'support', 'about', 'contact',
    'modules', 'module', 'plugins', 'plugin', 'themes', 'theme', 'templates',
    'vulns', 'portal', 'manage', 'management', 'controlpanel',
]

COMMON_FILES = [
    'index.php', 'index.html', 'index.htm', 'home.php', 'main.php',
    'login.php', 'login.html', 'logout.php', 'register.php', 'signup.php',
    'admin.php', 'dashboard.php', 'panel.php', 'profile.php', 'account.php',
    'config.php', 'configuration.php', 'settings.php', 'database.php', 'db.php',
    'connect.php', 'connection.php', 'init.php', 'functions.php', 'common.php',
    'upload.php', 'uploads.php', 'file.php', 'download.php', 'search.php',
    'contact.php', 'about.php', 'api.php', 'ajax.php', 'process.php',
    'data.php', 'get.php', 'fetch.php', 'load.php', 'send.php', 'mail.php',
    'data.json', 'app.js', 'bundle.js', 'main.js', 'vendor.js', 'runtime.js',
    'sw.js', 'service-worker.js', 'manifest.webmanifest',
    'info.php', 'phpinfo.php', 'test.php', 'debug.php', 'install.php',
    'robots.txt', 'sitemap.xml', 'sitemap.txt', '.htaccess', 'web.config',
    'readme.md', 'README.md', 'readme.txt', 'README.txt', 'changelog.txt',
    'license.txt', 'LICENSE', 'composer.json', 'package.json', 'package-lock.json',
    '.env', '.env.example', '.env.bak', '.git/config', '.git/HEAD',
    '.gitignore', '.svn/entries', '.DS_Store', 'Thumbs.db',
    'backup.sql', 'backup.zip', 'backup.tar.gz', 'dump.sql', 'database.sql',
    'db.sql', 'data.sql', 'users.sql', 'site.zip', 'www.zip', 'backup.bak',
    'error_log', 'errors.log', 'access.log', 'debug.log',
    'style.css', 'main.css', 'app.css', 'script.js', 'main.js', 'app.js',
    'jquery.js', 'bootstrap.css', 'bootstrap.js',
]

# Extensions reconnues comme « fichiers » (sinon traité comme dossier)
FILE_EXT_RE = re.compile(
    r'\.(php\d?|phtml|html?|js|mjs|css|json|xml|txt|md|sql|zip|tar|gz|bak|old|'
    r'env|ini|conf|cfg|log|yml|yaml|asp|aspx|jsp|py|rb|pl|cgi|sh|'
    r'png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|doc|docx|xls|xlsx|'
    r'map|lock|htaccess|htpasswd|git|svn|ds_store|db)$',
    re.IGNORECASE
)


class SiteMapper:
    """Cartographie l'arborescence d'un site web."""

    def __init__(self, http_client, logger=None):
        self.http = http_client
        self.logger = logger or get_logger().getChild('SiteMapper')
        self.base = ''
        self.netloc = ''
        self.scope = '/'                  # dossier ciblé en mode scopé ('/' = site entier)
        self.paths: Set[str] = set()      # chemins découverts (ex: /a/b.php)
        self.dir_status: Dict[str, int] = {}   # chemin -> code HTTP observé
        self.visited: Set[str] = set()    # URLs déjà crawlées
        self.request_count = 0
        self._404_baseline = None         # (status, longueur) d'une page inexistante
        self.content_words: Set[str] = set()   # mots extraits du site (dico dynamique)

    # ── utilitaires ────────────────────────────────────────────────

    def _same_site(self, url: str) -> bool:
        try:
            return urlparse(url).netloc == self.netloc
        except Exception:
            return False

    def _to_path(self, url: str) -> Optional[str]:
        """Convertit une URL en chemin normalisé (/dossier/fichier)"""
        try:
            p = urlparse(url).path
        except Exception:
            return None
        if not p:
            return None
        p = re.sub(r'/{2,}', '/', p)   # // -> /
        return p

    @staticmethod
    def _is_file(path: str) -> bool:
        """Détermine si un chemin pointe vers un fichier (extension) ou un dossier"""
        last = path.rstrip('/').split('/')[-1]
        return bool(FILE_EXT_RE.search(last))

    async def _request(self, url: str) -> Tuple[str, int, dict]:
        try:
            self.request_count += 1
            text, status, headers = await self.http.get(url)
            return text or '', status, headers or {}
        except Exception as e:
            self.logger.debug(f"req {url}: {e}")
            return '', 0, {}

    def _record(self, path: str, status: int = 200, is_file: Optional[bool] = None):
        """Enregistre un chemin et tous ses dossiers parents"""
        if not path or path == '/':
            return
        # Filtrer le bruit : segments encodés/control (%23n, #..., fragments)
        if '%' in path or '#' in path:
            return
        if any(not seg.strip() for seg in path.split('/') if seg == ''):
            pass
        # Déterminer le type (fichier explicite ou inféré)
        file_flag = is_file if is_file is not None else (self._is_file(path) and not path.endswith('/'))
        # Normaliser le marqueur dossier
        clean = path if (file_flag or path.endswith('/')) else path + '/'
        self.paths.add(clean)
        self.dir_status[clean] = status
        # Enregistrer les dossiers parents implicites
        parts = [seg for seg in path.split('/') if seg]
        cur = ''
        for seg in (parts[:-1] if file_flag else parts):
            cur += '/' + seg
            self.paths.add(cur + '/')   # marqueur dossier

    # ── 1. CRAWLING ────────────────────────────────────────────────

    def _extract_links(self, html: str, current_url: str) -> Set[str]:
        """Extrait tous les liens/ressources d'une page (HTML + CSS + JS)"""
        found = set()
        # href / src / action
        for m in re.finditer(r'(?:href|src|action|data-src)\s*=\s*["\']([^"\']+)["\']',
                             html, re.IGNORECASE):
            found.add(m.group(1))
        # CSS url(...)
        for m in re.finditer(r'url\(\s*["\']?([^"\')]+)["\']?\s*\)', html, re.IGNORECASE):
            found.add(m.group(1))
        # Chemins absolus dans le JS/HTML (chaînes commençant par / avec extension)
        for m in re.finditer(r'["\'](/[A-Za-z0-9_\-./]+\.[A-Za-z0-9]{1,6})["\']', html):
            found.add(m.group(1))
        # Liens de répertoires explicites
        for m in re.finditer(r'["\'](/[A-Za-z0-9_\-./]+/)["\']', html):
            found.add(m.group(1))

        # Normaliser en URLs absolues même-site
        result = set()
        for link in found:
            link = link.strip()
            if not link or link.startswith(('mailto:', 'tel:', 'javascript:', 'data:', '#')):
                continue
            absu = urljoin(current_url, link)
            absu, _ = urldefrag(absu)
            if self._same_site(absu):
                result.add(absu)
        return result

    def _collect_words(self, text: str):
        """
        Extrait des « mots » candidats depuis le contenu (dictionnaire dynamique,
        à la CeWL) : noms de fichiers référencés, identifiants, tokens du texte.
        Ces mots seront testés comme noms de fichiers/dossiers dans CHAQUE dossier.
        """
        if not text:
            return
        # 1. Noms de fichiers cités (sans extension) — les plus fiables
        for m in re.finditer(r'([A-Za-z0-9][A-Za-z0-9_\-]{1,40})\.(?:php|js|css|html?|json|'
                             r'png|jpe?g|gif|svg|webp|pdf|txt|xml|zip|sql|docx?|xlsx?)', text):
            self.content_words.add(m.group(1).lower())
        # 2. Segments de chemins cités (dossiers/routes)
        for m in re.finditer(r'["\'`]/?([A-Za-z0-9][A-Za-z0-9_\-]{2,40})/', text):
            self.content_words.add(m.group(1).lower())
        # 3. Identifiants/classes/ids notables
        for m in re.finditer(r'(?:id|class|data-[\w-]+)\s*=\s*["\']([A-Za-z0-9_\- ]{3,40})["\']', text):
            for tok in m.group(1).split():
                if 3 <= len(tok) <= 40:
                    self.content_words.add(tok.lower())

    def _derive_words_from_paths(self):
        """Ajoute au dictionnaire les segments des chemins déjà découverts."""
        for p in list(self.paths):
            for seg in p.split('/'):
                if not seg:
                    continue
                base = seg.rsplit('.', 1)[0]   # nom sans extension
                if 2 <= len(base) <= 40 and re.match(r'^[A-Za-z0-9][\w\-]+$', base):
                    self.content_words.add(base.lower())

    async def crawl(self, max_depth: int, max_pages: int, seed: Optional[str] = None):
        """Parcours BFS du site en suivant les liens (depuis `seed`, racine par défaut)"""
        self.logger.info(f"🕷️  Crawling (profondeur max {max_depth}, max {max_pages} pages)...")
        queue = deque([(seed or self.base, 0)])
        pages = 0

        while queue and pages < max_pages:
            url, depth = queue.popleft()
            url, _ = urldefrag(url)
            if url in self.visited:
                continue
            self.visited.add(url)

            text, status, headers = await self._request(url)
            path = self._to_path(url) or '/'
            if status and status < 400:
                self._record(path, status)
            pages += 1

            ctype = headers.get('Content-Type', '')
            if status and status < 400 and ('html' in ctype.lower() or text.lstrip().startswith('<')):
                self._collect_words(text)   # alimente le dictionnaire dynamique
                links = self._extract_links(text, url)
                for link in links:
                    lp = self._to_path(link)
                    if lp:
                        self._record(lp, 200)
                    if depth < max_depth and link not in self.visited:
                        queue.append((link, depth + 1))

            if pages % 10 == 0:
                self.logger.info(f"   … {pages} pages crawlées, {len(self.paths)} chemins trouvés")

        self.logger.info(f"   [+] Crawling terminé : {pages} pages, {len(self.paths)} chemins")

    async def crawl_discovered_pages(self, max_requests: int):
        """
        Miroir « façon HTTrack » : re-visite CHAQUE route/page découverte au
        contenu distinct (≠ page 404/accueil) et en extrait les ressources
        spécifiques (images, fichiers, liens propres à cette page). Permet de
        peupler des pages comme /livres/ ou /galerie/ avec leurs propres médias.
        Les faux positifs éventuels seront retirés par la passe de vérification.
        """
        if not getattr(self, '_404_sigs', None):
            await self._establish_404()
        scope = getattr(self, 'scope', '/')
        pages = sorted(p for p in self.paths if p.endswith('/') and p.startswith(scope))
        if not pages:
            return
        self.logger.info(f"🪞 Extraction du contenu de {len(pages)} pages/routes découvertes...")
        sem = asyncio.Semaphore(20)
        gained = [0]

        async def visit(p):
            async with sem:
                if self.request_count >= max_requests:
                    return
                url = urljoin(self.base, p)
                text, status, headers = await self._request(url)
                if status != 200 or 'html' not in headers.get('Content-Type', '').lower():
                    return
                # Ignorer les routes catch-all / soft-404 (contenu = accueil/404)
                sig = self._signature(text)
                if any(sig[1] == x[1] or abs(sig[0] - x[0]) <= max(64, int(x[0] * 0.02))
                       for x in self._404_sigs):
                    return
                self._collect_words(text)
                before = len(self.paths)
                for link in self._extract_links(text, url):
                    lp = self._to_path(link)
                    # N'enregistrer que les RESSOURCES (avec extension), pas les
                    # liens de routes relatifs — ça évite les faux nids et le bruit.
                    if lp and self._is_file(lp):
                        self._record(lp)
                gained[0] += len(self.paths) - before

        for i in range(0, len(pages), 40):
            if self.request_count >= max_requests:
                break
            await asyncio.gather(*[visit(p) for p in pages[i:i + 40]])
        self.logger.info(f"   [+] {gained[0]} nouvelle(s) ressource(s) extraite(s) des pages")

    # ── 2. ROBOTS.TXT + SITEMAP.XML ────────────────────────────────

    async def parse_robots_sitemap(self):
        self.logger.info("📜 Analyse de robots.txt et sitemap.xml...")
        # robots.txt
        text, status, _ = await self._request(urljoin(self.base, '/robots.txt'))
        if status == 200 and text:
            count = 0
            for m in re.finditer(r'(?:Disallow|Allow|Sitemap)\s*:\s*(\S+)', text, re.IGNORECASE):
                val = m.group(1)
                if val.startswith('http'):
                    if self._same_site(val):
                        p = self._to_path(val)
                        if p: self._record(p); count += 1
                else:
                    p = re.sub(r'/{2,}', '/', val.split('?')[0])
                    # Ignorer les motifs (wildcards) : /*.bak$, /*.php$, /%23..., etc.
                    if any(ch in p for ch in '*$') or '%' in p:
                        continue
                    if p.startswith('/') and p != '/':
                        self._record(p); count += 1
            self.logger.info(f"   [+] robots.txt : {count} chemins divulgués")

        # sitemap.xml
        for sm in ('/sitemap.xml', '/sitemap_index.xml', '/sitemap.txt'):
            text, status, _ = await self._request(urljoin(self.base, sm))
            if status == 200 and text:
                count = 0
                for m in re.finditer(r'<loc>\s*([^<\s]+)\s*</loc>', text, re.IGNORECASE):
                    if self._same_site(m.group(1)):
                        p = self._to_path(m.group(1))
                        if p: self._record(p); count += 1
                if count:
                    self.logger.info(f"   [+] {sm} : {count} URLs")

    # ── 3. BRUTE-FORCE PAR DICTIONNAIRE ────────────────────────────

    @staticmethod
    def _signature(text: str) -> Tuple[int, str]:
        """
        Empreinte de contenu robuste aux variations mineures (chiffres, URLs).
        Sert à reconnaître une page 404/catch-all même si l'URL change.
        """
        import hashlib
        t = text or ''
        norm = re.sub(r'\d+', '', t)
        norm = re.sub(r'(?:href|src|action)\s*=\s*["\'][^"\']*["\']', '', norm)
        return (len(t), hashlib.md5(norm.encode('utf-8', 'ignore')).hexdigest())

    @staticmethod
    def _is_autoindex(text: str) -> bool:
        """Vrai uniquement si la réponse est un VRAI listing de dossier (autoindex)"""
        if not text:
            return False
        head = text[:3000].lower()
        return ('index of /' in head
                or '<title>index of' in head
                or '?c=n;o=d' in head            # liens de tri Apache
                or 'directory listing for' in head)  # autoindex Python/autres

    async def _establish_404(self):
        """
        Empreinte de page inexistante + détection de routage catch-all
        (sites où TOUTE URL renvoie 200 — SPA, routeur générique).
        """
        import random, string
        self._404_status = None
        self._404_sigs = []
        for _ in range(2):
            rand = 'woma_' + ''.join(random.choices(string.ascii_lowercase, k=12))
            text, status, _ = await self._request(urljoin(self.base, '/' + rand))
            if self._404_status is None:
                self._404_status = status
            self._404_sigs.append(self._signature(text))
        # Un dossier inexistant
        rand = 'woma_' + ''.join(random.choices(string.ascii_lowercase, k=10))
        t2, s2, _ = await self._request(urljoin(self.base, '/' + rand + '/'))
        self._404_sigs.append(self._signature(t2))

        self._catch_all = (self._404_status == 200 and self._404_sigs[0][0] > 150)
        if self._catch_all:
            self.logger.warning("   [!] Routage catch-all détecté (toute URL renvoie 200) — "
                                "comparaison de contenu activée, fiabilité réduite")
        else:
            self.logger.info(f"   [i] Empreinte 404 : status={self._404_status}")

    def _looks_found(self, status: int, text: str) -> bool:
        """Vrai si la réponse correspond à une VRAIE ressource (et non un soft-404)"""
        if status in (301, 302, 307, 308, 401, 403):
            return True   # existe (redirection ou accès refusé)
        if status != 200:
            return False
        if not getattr(self, '_404_sigs', None) or self._404_status != 200:
            return True
        sig = self._signature(text)
        for s in self._404_sigs:
            if sig[1] == s[1]:
                return False   # contenu identique au 404/catch-all
            # Plancher proportionnel : 64 octets fixes écrasent le signal sur
            # les petites réponses (un fichier sensible de quelques dizaines
            # d'octets doit rester distinguable d'une page d'erreur aussi
            # petite) ; le plancher plus large ne s'applique qu'aux grandes
            # pages où le bruit dynamique (session/CSRF/pub) le justifie.
            tol = 64 if s[0] > 1000 else max(16, int(s[0] * 0.05))
            if abs(sig[0] - s[0]) <= tol:
                return False   # taille quasi identique → soft-404
        return True

    # Dossiers non énumérables par dictionnaire (on les liste mais on n'y
    # gaspille pas le brute-force : noms de paquets aléatoires, etc.)
    SKIP_RECURSE = {'node_modules', 'vendor', '.git', '.svn', 'wp-includes',
                    'fonts', 'webfonts', 'cache'}

    async def _explore_dir(self, root: str, sem, max_requests: int) -> List[str]:
        """
        Explore un dossier : autoindex + brute-force du dictionnaire dedans.
        Retourne la liste des sous-dossiers découverts (à explorer ensuite).
        """
        found_dirs = []

        # 1. Récupérer le dossier lui-même (une seule fois) pour le classifier
        text, status, headers = await self._request(urljoin(self.base, root))
        autoindex = self._is_autoindex(text)

        # Listing automatique réel (autoindex) → contenu exact
        if autoindex:
            n = 0
            for link in self._extract_links(text, urljoin(self.base, root)):
                lp = self._to_path(link)
                if lp and lp.startswith(root) and lp != root:
                    self._record(lp); n += 1
                    if lp.endswith('/'):
                        found_dirs.append(lp)
            if n:
                self.logger.info(f"   [📂] Listing autoindex : {root} ({n} entrées)")

        dirname = root.rstrip('/').split('/')[-1].lower()
        depth = root.rstrip('/').count('/')
        if dirname in self.SKIP_RECURSE:
            return found_dirs

        # 2. Empreinte LOCALE : tester un enfant ALÉATOIRE de ce dossier.
        #    Tout candidat qui ne s'en distingue pas sera rejeté → élimine les
        #    faux positifs propres à CE dossier (403 globaux, catch-all, soft-404).
        import random, string
        rnd = 'woma' + ''.join(random.choices(string.ascii_lowercase, k=10))
        bt, bstatus, _ = await self._request(urljoin(self.base, re.sub(r'/{2,}', '/', root + rnd)))
        local = (bstatus, self._signature(bt))

        if not autoindex and root != '/':
            # Route catch-all : l'enfant aléatoire renvoie la page d'accueil globale
            # → tout y est faux, on saute (économie de requêtes).
            # NB : on NE saute PAS les dossiers 403 : ils peuvent contenir des
            # fichiers lisibles (ex. /php/index.php en 200) que _differs détectera.
            if bstatus == 200:
                sig = self._signature(bt)
                if any(sig[1] == s[1] or abs(sig[0] - s[0]) <= max(64, int(s[0] * 0.02))
                       for s in self._404_sigs):
                    return found_dirs

        # 3. Brute-force par dictionnaire
        candidates = []
        for d in COMMON_DIRS:
            candidates.append((re.sub(r'/{2,}', '/', root + d + '/'), False))   # dossier
        for f in COMMON_FILES:
            # Fichiers cachés (.git, .svn, .htaccess, .env…) : UNIQUEMENT à la
            # racine. Apache les 403 globalement (règle de déni), donc dans les
            # sous-dossiers leur 403 est un faux positif, pas une vraie présence.
            if f.startswith('.') and depth >= 1:
                continue
            candidates.append((re.sub(r'/{2,}', '/', root + f), True))          # fichier

        # 3b. DICTIONNAIRE DYNAMIQUE : mots extraits du site (noms de fichiers vus
        #     ailleurs, routes, identifiants) testés avec les extensions courantes.
        #     C'est ce qui permet de trouver ex. livres/grammaire.pdf quand
        #     « grammaire » apparaît dans images/grammaire.jpeg.
        exts = getattr(self, '_word_exts', ['.php', '.html', '.js', '.json', '.pdf', '.jpg', '.png'])
        cap = getattr(self, '_word_cap', 80)
        words = sorted(self.content_words)[:cap]
        for w in words:
            candidates.append((re.sub(r'/{2,}', '/', root + w + '/'), False))   # sous-dossier
            for ext in exts:
                candidates.append((re.sub(r'/{2,}', '/', root + w + ext), True))  # fichier

        async def probe(path, is_file):
            async with sem:
                if self.request_count >= max_requests:
                    return
                t, s, h = await self._request(urljoin(self.base, path))
                if self._differs(s, t, local):
                    self._record(path, s, is_file=is_file)
                    tag = {301: '→', 302: '→', 403: '⛔', 401: '🔒'}.get(s, '✓')
                    self.logger.info(f"   [{tag}] {path}  (HTTP {s})")
                    if not is_file:
                        found_dirs.append(path)
                        if s == 200 and self._is_autoindex(t):
                            for link in self._extract_links(t, urljoin(self.base, path)):
                                lp = self._to_path(link)
                                if lp and lp.startswith(path) and lp != path:
                                    self._record(lp)
                                    if lp.endswith('/'):
                                        found_dirs.append(lp)

        for i in range(0, len(candidates), 50):
            if self.request_count >= max_requests:
                break
            await asyncio.gather(*[probe(p, f) for p, f in candidates[i:i+50]])

        return found_dirs

    def _differs(self, status: int, text: str, local: Tuple[int, Tuple]) -> bool:
        """
        Vrai si la réponse se distingue de l'empreinte locale du dossier
        (= ressource réelle), faux si elle y ressemble (= faux positif).
        """
        b_status, b_sig = local
        if status in (301, 302, 307, 308):
            return b_status not in (301, 302, 307, 308)
        if status in (401, 403):
            return b_status not in (401, 403)   # 403 réel seulement si l'enfant aléatoire ne 403 pas
        if status == 200:
            if b_status != 200:
                return True
            sig = self._signature(text)
            if sig[1] == b_sig[1]:
                return False
            if abs(sig[0] - b_sig[0]) <= max(64, int(b_sig[0] * 0.02)):
                return False
            return True
        return False

    async def brute_force(self, deep: bool, max_requests: int = 3000, seed: str = '/'):
        """
        Brute-force RÉCURSIF : explore `seed` (racine par défaut, ou un dossier
        précis en mode scopé), puis chaque dossier découvert SOUS ce `seed`,
        et descend dans les sous-dossiers jusqu'à épuisement (dans les limites).
        Combine listing automatique (autoindex) + dictionnaire.
        """
        self.logger.info(f"🔨 Brute-force récursif depuis {seed} (dossiers + sous-dossiers + fichiers)...")
        await self._establish_404()

        # Dictionnaire dynamique : enrichir avec les segments déjà découverts
        self._derive_words_from_paths()
        # Limites du dictionnaire dynamique selon le mode
        self._word_cap = 200 if deep else 80
        self._word_exts = (['.php', '.html', '.htm', '.js', '.json', '.css', '.pdf', '.txt',
                            '.xml', '.jpg', '.jpeg', '.png', '.gif', '.svg', '.zip', '.sql', '.bak']
                           if deep else
                           ['.php', '.html', '.js', '.json', '.pdf', '.jpg', '.jpeg', '.png'])
        self.logger.info(f"   [i] Dictionnaire dynamique : {len(self.content_words)} mots extraits du site")

        max_dirs = 250 if deep else 120
        max_depth = 10 if deep else 6
        sem = asyncio.Semaphore(25)

        processed: Set[str] = set()
        queued: Set[str] = set()
        frontier: deque = deque()

        def enqueue(d):
            d = re.sub(r'/{2,}', '/', d)
            if d not in processed and d not in queued:
                queued.add(d)
                frontier.append(d)

        # Amorcer avec `seed` + tous les dossiers déjà découverts SOUS `seed`
        # (crawl/robots) — en mode scopé, on ne s'échappe pas du dossier ciblé.
        enqueue(seed)
        for p in sorted(d for d in self.paths if d.endswith('/') and d.startswith(seed)):
            enqueue(p)

        while frontier and len(processed) < max_dirs and self.request_count < max_requests:
            root = frontier.popleft()
            queued.discard(root)
            if root in processed:
                continue
            processed.add(root)

            depth = root.rstrip('/').count('/')
            if depth > max_depth:
                continue

            new_dirs = await self._explore_dir(root, sem, max_requests)
            for nd in new_dirs:
                enqueue(nd)
            # Intégrer aussi tout dossier découvert entre-temps (par listing), sous `seed`
            for p in [d for d in self.paths if d.endswith('/') and d.startswith(seed)]:
                enqueue(p)

            if len(processed) % 5 == 0:
                self.logger.info(f"   … {len(processed)} dossiers explorés, "
                                 f"{len([p for p in self.paths if not p.endswith('/')])} fichiers, "
                                 f"{self.request_count} requêtes")

        self.logger.info(f"   [+] Brute-force terminé : {len(processed)} dossiers explorés, "
                         f"{self.request_count} requêtes")

    # ── CONSTRUCTION ET RENDU DE L'ARBRE ───────────────────────────

    async def verify_paths(self, max_requests: int = 4000) -> int:
        """
        Passe de VÉRIFICATION anti-invention : re-teste chaque chemin découvert
        et supprime tout ce qui renvoie un 404 (ou soft-404 identique à l'accueil).
        Garantit que l'arbre ne contient QUE des ressources réellement accessibles.
        Renvoie le nombre de faux positifs retirés.
        """
        if not getattr(self, '_404_sigs', None):
            await self._establish_404()

        all_paths = sorted(self.paths)
        if not all_paths:
            return 0
        self.logger.info(f"✔️  Vérification des {len(all_paths)} chemins découverts (anti-faux positifs)...")

        verified: Set[str] = set()
        removed = [0]
        sem = asyncio.Semaphore(20)

        async def check(p):
            async with sem:
                if self.request_count >= max_requests:
                    verified.add(p)   # budget épuisé : on garde par prudence
                    return
                text, status, _ = await self._request(urljoin(self.base, p))
                exists = False
                if status in (301, 302, 307, 308, 401, 403):
                    exists = True                      # présent (protégé/redirigé)
                elif status == 200:
                    if self._404_status != 200:
                        exists = True
                    else:
                        sig = self._signature(text)
                        exists = not any(
                            sig[1] == x[1] or abs(sig[0] - x[0]) <= max(64, int(x[0] * 0.02))
                            for x in self._404_sigs)
                if exists:
                    verified.add(p)
                else:
                    removed[0] += 1

        for i in range(0, len(all_paths), 50):
            await asyncio.gather(*[check(p) for p in all_paths[i:i + 50]])

        # Reconstruire self.paths uniquement à partir des chemins confirmés
        # (les dossiers parents des fichiers confirmés sont recréés automatiquement).
        self.paths = set()
        self.dir_status = {}
        for p in sorted(verified):
            self._record(p, is_file=not p.endswith('/'))

        self.logger.info(f"   [+] {len(self.paths)} chemins confirmés · "
                         f"{removed[0]} faux positifs retirés")
        return removed[0]

    def build_tree(self) -> Dict:
        """Construit un arbre imbriqué à partir des chemins plats"""
        tree = {}
        for path in self.paths:
            parts = [seg for seg in path.split('/') if seg]
            if not parts:
                continue
            # Le type est porté par le « / » final (posé par _record),
            # PAS ré-inféré (sinon les fichiers sans extension — .git/config,
            # HEAD, .htaccess — seraient pris pour des dossiers).
            leaf_is_file = not path.endswith('/')
            node = tree
            for i, seg in enumerate(parts):
                is_last = (i == len(parts) - 1)
                is_file = is_last and leaf_is_file
                key = seg + ('' if is_file else '/')
                if key not in node:
                    node[key] = {'_file': is_file, 'children': {}}
                node = node[key]['children']
        return tree

    def render_tree(self, tree: Dict, prefix: str = '') -> List[str]:
        """Rend l'arbre en lignes ASCII (├── └── │)"""
        lines = []
        # Trier : dossiers d'abord, puis fichiers, alphabétiquement
        items = sorted(tree.items(),
                       key=lambda kv: (kv[1]['_file'], kv[0].lower()))
        for idx, (name, meta) in enumerate(items):
            is_last = (idx == len(items) - 1)
            connector = '└── ' if is_last else '├── '
            status = self.dir_status.get('/' + prefix.replace('│', '').strip(), None)
            lines.append(prefix + connector + name)
            if meta['children']:
                extension = '    ' if is_last else '│   '
                lines.extend(self.render_tree(meta['children'], prefix + extension))
        return lines

    # ── POINT D'ENTRÉE ─────────────────────────────────────────────

    async def map_site(self, url: str, options: Dict) -> Dict:
        # Normaliser la base
        if '://' not in url:
            url = 'http://' + url
        parsed = urlparse(url)
        self.netloc = parsed.netloc
        self.base = f"{parsed.scheme}://{parsed.netloc}"

        # Cartographie SCOPÉE : si l'URL fournie contient un chemin de dossier
        # (ex: https://site/contact/), on cartographie UNIQUEMENT ce sous-dossier
        # au lieu du site entier — même moteur, périmètre restreint.
        raw_path = parsed.path or '/'
        self.scope = raw_path if raw_path.endswith('/') else raw_path.rsplit('/', 1)[0] + '/'
        if not self.scope:
            self.scope = '/'
        scoped = self.scope != '/'

        self.logger.info("=" * 60)
        self.logger.info("  WOMA — CARTOGRAPHIE DE L'ARCHITECTURE DU SITE")
        self.logger.info(f"  Cible : {self.base}{self.scope if scoped else ''}")
        if scoped:
            self.logger.info(f"  Portée : dossier {self.scope} uniquement (scopé)")
        self.logger.info("=" * 60)

        deep_brute = options.get('deep', False)
        depth = int(options.get('depth', 4 if deep_brute else 3))
        max_pages = int(options.get('max_pages', 400 if deep_brute else 250))
        do_brute = options.get('brute', True)
        # Budget élevé : la découverte par dictionnaire dynamique teste beaucoup
        # de combinaisons (mots × extensions × dossiers), comme ffuf/feroxbuster.
        max_requests = int(options.get('max_requests', 30000 if deep_brute else 12000))

        # Le recon multi-sources (canaux .git/.svn/sourcemaps du SITE ENTIER) est
        # hors sujet en mode scopé (dossier précis) — désactivé par défaut, mais
        # explicitement réactivable via options={'recon': True}.
        do_recon = options.get('recon', not scoped)

        # 1. Crawling (suit les liens, parse les listings au passage) — depuis le scope
        await self.crawl(depth, max_pages, seed=urljoin(self.base, self.scope))
        # 2. robots/sitemap (fichiers globaux au site, toujours à la racine)
        await self.parse_robots_sitemap()
        # 3. brute-force récursif (scope → sous-dossiers → fichiers)
        if do_brute:
            await self.brute_force(deep_brute, max_requests, seed=self.scope)
        # 3b. Miroir façon HTTrack : re-visiter chaque route/page découverte pour
        #     en extraire les ressources spécifiques (médias de /galerie/, etc.).
        await self.crawl_discovered_pages(max_requests)
        # 3c. RENDU JavaScript (optionnel, --render) : exécute le JS de chaque
        #     route dans Chromium headless et capture les ressources chargées
        #     dynamiquement (le SEUL moyen pour le contenu des SPA).
        if options.get('render', False):
            try:
                from core.renderer import RenderEngine
                ua = None
                ident = {}
                try:
                    ua = self.http.anonymizer.get_headers().get('User-Agent')
                except Exception:
                    pass
                try:
                    from core.geo_coherence import render_identity
                    ident = render_identity(getattr(self.http, 'config', {}) or {})
                except Exception:
                    ident = {}
                renderer = RenderEngine(ua, self.logger.getChild('render'), identity=ident)
                route_urls = [self.base] + [urljoin(self.base, p)
                                            for p in sorted(d for d in self.paths
                                                             if d.endswith('/') and d.startswith(self.scope))]
                rendered = await renderer.render_urls(self.base, route_urls)
                for p in rendered:
                    self._record(p)
            except Exception as e:
                self.logger.error(f"Erreur rendu JS : {e}")
        # 4. Reconnaissance multi-sources (canaux de fuite : .git, sourcemaps,
        #    .DS_Store, archives web, JS) — découvre les fichiers NON liés et
        #    aux noms non devinables.
        recon_result = {}
        if do_recon:
            try:
                from core.recon import ReconEngine
                recon = ReconEngine(self.http, self.logger.getChild('recon'))
                recon_result = await recon.harvest(self.base, set(self.paths))
                for p in recon_result.get('new_paths', []):
                    self._record(p)
            except Exception as e:
                self.logger.error(f"Erreur recon : {e}")

        # 5. VÉRIFICATION anti-invention : ne garder que les chemins réellement
        #    accessibles (supprime les 404/soft-404 issus de robots, sitemap,
        #    liens cassés, .git non déployé…).
        false_positives = 0
        if options.get('verify', True):
            false_positives = await self.verify_paths(max_requests + 4000)

        # Filtrage final : en mode scopé, ne garder QUE ce qui est sous le
        # dossier ciblé (au cas où crawl/robots/recon auraient débordé du scope).
        if scoped:
            self.paths = {p for p in self.paths if p.startswith(self.scope)}
            self.dir_status = {k: v for k, v in self.dir_status.items() if k.startswith(self.scope)}

        # Construire l'arbre — relatif au scope (le dossier ciblé devient la racine
        # affichée), exactement comme run_local() le fait pour un dossier local.
        if scoped:
            rel_paths = {p[len(self.scope):] for p in self.paths
                         if p != self.scope and p.startswith(self.scope)}
            abs_paths, self.paths = self.paths, rel_paths
            tree = self.build_tree()
            self.paths = abs_paths   # restaurer les chemins absolus (stats/export)
            tree_lines = [f"{self.netloc}{self.scope}"]
        else:
            tree = self.build_tree()
            tree_lines = [self.base.split('://')[-1] + '/']
        tree_lines.extend(self.render_tree(tree))

        # Statistiques + classement par type
        dirs = sorted([p for p in self.paths if p.endswith('/')])
        files = sorted([p for p in self.paths if not p.endswith('/') and self._is_file(p)])
        by_type: Dict[str, List[str]] = {}
        for f in files:
            ext = f.rsplit('.', 1)[-1].lower() if '.' in f else 'other'
            by_type.setdefault(ext, []).append(f)

        result = {
            'base': self.base,
            'scoped': scoped,
            'scope': self.scope,
            'stats': {
                'directories': len(dirs),
                'files': len(files),
                'total': len(self.paths),
                'requests': self.request_count,
                'false_positives_removed': false_positives,
            },
            'tree_lines': tree_lines,
            'directories': dirs,
            'files': files,
            'by_type': {k: len(v) for k, v in sorted(by_type.items())},
            'paths': sorted(self.paths),
            'recon_channels': recon_result.get('channels', {}),
            'recon_notes': recon_result.get('notes', []),
        }

        # Export du plan du site
        self._export(result)

        self.logger.info("=" * 60)
        self.logger.info(f"  [OK] Cartographie terminée : "
                         f"{len(dirs)} dossiers, {len(files)} fichiers "
                         f"({self.request_count} requêtes)")
        self.logger.info("=" * 60)
        return result

    def _export(self, result: Dict):
        """Exporte le plan du site (arbre .txt + données .json)"""
        try:
            d = OUTPUT_DIR / 'maps'
            d.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            host = self.netloc.replace(':', '_')
            txt = d / f"map_{host}_{ts}.txt"
            with open(txt, 'w', encoding='utf-8') as f:
                f.write('\n'.join(result['tree_lines']))
            jsn = d / f"map_{host}_{ts}.json"
            with open(jsn, 'w', encoding='utf-8') as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
            result['export'] = {'txt': str(txt), 'json': str(jsn)}
            self.logger.info(f"💾 Plan exporté : {txt}")
        except Exception as e:
            self.logger.error(f"Erreur export plan : {e}")


class MapperEngine:
    """Façade pour lancer la cartographie (utilise le client HTTP anonymisé)."""

    def __init__(self, config: Dict):
        self.config = config
        self.logger = get_logger().getChild('MapperEngine')

    async def run(self, url: str, options: Dict) -> Dict:
        from core.secure_http_client import SecureHTTPClient
        http = SecureHTTPClient(self.config)
        try:
            mapper = SiteMapper(http, self.logger.getChild('map'))
            return await mapper.map_site(url, options)
        finally:
            await http.close()

    async def run_local(self, path: str, options: Dict) -> Dict:
        """
        Cartographie WHITE-BOX : liste 100 % d'un dossier LOCAL (comme `tree`).
        Aucune requête réseau — arborescence complète, réelle et exacte.
        """
        import os
        mapper = SiteMapper(None, self.logger.getChild('local'))
        base_path = os.path.abspath(path)
        self.logger.info("=" * 60)
        self.logger.info("  WOMA — CARTOGRAPHIE LOCALE (white-box)")
        self.logger.info(f"  Dossier : {base_path}")
        self.logger.info("=" * 60)

        if not os.path.isdir(base_path):
            self.logger.error(f"[X] Dossier introuvable : {base_path}")
            return {'error': f"Dossier introuvable : {base_path}"}

        # Dossiers à ignorer par défaut (bruit volumineux)
        skip = set(options.get('skip', ['node_modules', '.git', 'vendor', '__pycache__',
                                        '.svn', '.idea', '.vscode']))
        include_hidden = options.get('hidden', True)

        n_files = n_dirs = 0
        for root, dirs, files in os.walk(base_path):
            # Filtrer les dossiers ignorés
            dirs[:] = [d for d in dirs if d not in skip
                       and (include_hidden or not d.startswith('.'))]
            rel_root = os.path.relpath(root, base_path).replace('\\', '/')
            prefix = '' if rel_root == '.' else '/' + rel_root
            for d in dirs:
                mapper.paths.add(re.sub(r'/{2,}', '/', prefix + '/' + d) + '/')
                n_dirs += 1
            for f in files:
                if not include_hidden and f.startswith('.'):
                    continue
                mapper.paths.add(re.sub(r'/{2,}', '/', prefix + '/' + f))
                n_files += 1

        tree = mapper.build_tree()
        root_name = os.path.basename(base_path.rstrip('/\\')) or base_path
        tree_lines = [root_name + '/']
        tree_lines.extend(mapper.render_tree(tree))

        files_list = sorted(p for p in mapper.paths if not p.endswith('/'))
        dirs_list = sorted(p for p in mapper.paths if p.endswith('/'))
        by_type: Dict[str, int] = {}
        for f in files_list:
            ext = f.rsplit('.', 1)[-1].lower() if '.' in f.split('/')[-1] else 'other'
            by_type[ext] = by_type.get(ext, 0) + 1

        result = {
            'base': base_path,
            'local': True,
            'stats': {'directories': len(dirs_list), 'files': len(files_list),
                      'total': len(mapper.paths), 'requests': 0, 'false_positives_removed': 0},
            'tree_lines': tree_lines,
            'directories': dirs_list,
            'files': files_list,
            'by_type': dict(sorted(by_type.items())),
            'paths': sorted(mapper.paths),
            'recon_channels': {}, 'recon_notes': [],
        }
        mapper.netloc = root_name
        mapper.base = base_path
        mapper._export(result)
        self.logger.info("=" * 60)
        self.logger.info(f"  [OK] Cartographie locale : {len(dirs_list)} dossiers, "
                         f"{len(files_list)} fichiers (100% complet)")
        self.logger.info("=" * 60)
        return result
