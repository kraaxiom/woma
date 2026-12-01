# core/recon.py
"""
WOMA Advanced Recon — Découverte multi-sources de l'arborescence
================================================================
Va bien au-delà du crawl + brute-force : récupère les fichiers QUI FUITENT
par des canaux indirects, ce qui permet de découvrir des fichiers même
sans autoindex, sans lien, et aux noms NON devinables.

Canaux exploités (du plus puissant au plus situationnel) :

  1. GIT LEAK      — si /.git/ est exposé, on parse /.git/index qui contient
                     la LISTE EXACTE de tous les fichiers du dépôt (noms
                     complets, même non devinables). On lit aussi les refs
                     et les logs. → reconstruction de l'arbre source.
  2. SVN LEAK      — /.svn/wc.db ou /.svn/entries listent les fichiers.
  3. SOURCE MAPS   — /*.js.map contient le tableau `sources` = l'arbre
                     source complet du front-end (webpack/vite/etc.).
  4. .DS_Store     — fichier macOS qui contient la liste des fichiers du
                     dossier où il se trouve.
  5. WEB ARCHIVES  — Wayback (archive.org), urlscan.io, AlienVault OTX :
                     toutes les URLs historiques jamais observées.
  6. JS ANALYSIS   — extraction des chemins/endpoints embarqués dans les
                     bundles JavaScript (à la LinkFinder).

⚠️  Usage autorisé uniquement (cible vous appartenant ou autorisée).
"""

import asyncio
import re
import json
import struct
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from utils.logger import get_logger


class ReconEngine:
    """Moteur de reconnaissance multi-sources."""

    def __init__(self, http_client, logger=None):
        self.http = http_client
        self.logger = logger or get_logger().getChild('Recon')
        self.base = ''
        self.netloc = ''
        self.found: Set[str] = set()        # chemins découverts
        self.channels: Dict[str, int] = {}  # canal -> nb de trouvailles
        self.notes: List[str] = []          # constats notables (ex: .git dumpable)

    # ── utilitaires ────────────────────────────────────────────────

    async def _get(self, path: str) -> Tuple[bytes, int, dict]:
        """GET renvoyant le corps BRUT (bytes) — nécessaire pour les binaires."""
        url = path if path.startswith('http') else urljoin(self.base, path)
        try:
            # SecureHTTPClient.get renvoie du texte ; on récupère les bytes via .request
            text, status, headers = await self.http.get(url)
            raw = (text or '').encode('utf-8', 'replace')
            return raw, status, headers or {}
        except Exception as e:
            self.logger.debug(f"recon get {path}: {e}")
            return b'', 0, {}

    async def _get_binary(self, path: str) -> Tuple[bytes, int, dict]:
        """GET binaire fiable — passe par le client sécurisé (donc le proxy/Tor) pour
        préserver les octets ET ne jamais fuiter l'IP réelle."""
        url = path if path.startswith('http') else urljoin(self.base, path)
        try:
            if hasattr(self.http, 'get_bytes'):
                return await self.http.get_bytes(url)
            # Repli : client sans get_bytes → on encode le texte (perte binaire possible)
            text, status, headers = await self.http.get(url)
            return (text or '').encode('utf-8', 'replace'), status, headers or {}
        except Exception as e:
            self.logger.debug(f"recon getbin {path}: {e}")
            return b'', 0, {}

    def _record(self, path: str, channel: str):
        if not path:
            return
        path = re.sub(r'/{2,}', '/', path.strip())
        if not path.startswith('/'):
            path = '/' + path
        if '#' in path or path.endswith(('//',)):
            return
        if path not in self.found:
            self.found.add(path)
            self.channels[channel] = self.channels.get(channel, 0) + 1

    # ══════════════════════════════════════════════════════════════
    #  CANAL 1 : FUITE GIT (.git/index → arbre source complet)
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def parse_git_index(data: bytes) -> List[str]:
        """
        Parse le binaire .git/index (format DIRC v2/v3) et renvoie la liste
        EXACTE de tous les fichiers suivis par git.
        """
        files = []
        if len(data) < 12 or data[:4] != b'DIRC':
            return files
        version = struct.unpack('>I', data[4:8])[0]
        count = struct.unpack('>I', data[8:12])[0]
        off = 12
        for _ in range(count):
            if off + 62 > len(data):
                break
            flags = struct.unpack('>H', data[off + 60:off + 62])[0]
            name_len = flags & 0x0FFF
            start = off + 62
            if name_len < 0xFFF and start + name_len <= len(data):
                name = data[start:start + name_len]
                total = 62 + name_len
            else:
                # nom long : terminé par NUL
                end = data.find(b'\x00', start)
                if end == -1:
                    break
                name = data[start:end]
                total = end - off
            try:
                files.append(name.decode('utf-8'))
            except UnicodeDecodeError:
                files.append(name.decode('latin-1', 'replace'))
            # padding : 1 à 8 octets NUL pour aligner sur 8
            pad = 8 - (total % 8)
            if pad == 0:
                pad = 8
            off += total + pad
        return files

    async def harvest_git(self):
        """Détecte et exploite une fuite .git."""
        # Confirmer l'exposition via .git/HEAD
        head, status, _ = await self._get_binary('/.git/HEAD')
        if status != 200 or b'ref:' not in head[:64] and b'\n' not in head[:64]:
            # Pas de .git lisible (403/404) — on abandonne ce canal
            self.logger.info("   [git] .git non exposé (ou bloqué)")
            return
        self.logger.warning("   [git] 🔴 /.git/ EXPOSÉ — extraction de l'arbre source !")
        self.notes.append("Fuite .git détectée : code source potentiellement récupérable (git-dumper).")

        # Parser .git/index → liste complète des fichiers
        idx, s2, _ = await self._get_binary('/.git/index')
        if s2 == 200 and idx[:4] == b'DIRC':
            files = self.parse_git_index(idx)
            for f in files:
                self._record('/' + f, 'git')
            self.logger.info(f"   [git] {len(files)} fichiers reconstruits depuis .git/index")

        # On NE surface PAS la plomberie .git (refs/logs/objects) dans l'arbre :
        # seuls les fichiers source reconstruits intéressent l'architecture.
        # La note ci-dessus signale déjà l'exposition.

    # ══════════════════════════════════════════════════════════════
    #  CANAL 2 : FUITE SVN
    # ══════════════════════════════════════════════════════════════

    async def harvest_svn(self):
        b, st, _ = await self._get_binary('/.svn/wc.db')
        if st == 200 and b[:15] == b'SQLite format 3':
            # Extraire les chemins (chaînes lisibles dans la base SQLite)
            self.notes.append("Fuite .svn/wc.db détectée.")
            for m in re.finditer(rb'[\x20-\x7e]{3,}\.(?:php|js|html?|css|py|sql|json|txt)', b):
                self._record('/' + m.group(0).decode('latin-1'), 'svn')
            self.logger.warning("   [svn] 🔴 /.svn/wc.db exposé")
        else:
            ent, st2, _ = await self._get_binary('/.svn/entries')
            if st2 == 200 and ent and ent[:20].strip().isdigit():
                for line in ent.decode('latin-1', 'replace').splitlines():
                    line = line.strip()
                    if line and '.' in line and '/' not in line and len(line) < 80:
                        self._record('/' + line, 'svn')

    # ══════════════════════════════════════════════════════════════
    #  CANAL 3 : SOURCE MAPS (.js.map / .css.map → arbre source front)
    # ══════════════════════════════════════════════════════════════

    async def harvest_sourcemaps(self, js_files: List[str]):
        candidates = set()
        for js in js_files:
            candidates.add(js + '.map')
        # Quelques noms classiques
        candidates.update(['/dist/app.js.map', '/dist/bundle.js.map',
                           '/static/js/main.js.map', '/assets/index.js.map'])
        for cand in candidates:
            b, st, _ = await self._get_binary(cand)
            if st == 200 and b[:1] in (b'{', b')'):
                try:
                    txt = b.decode('utf-8', 'replace')
                    txt = txt.lstrip(")]}'")   # certains maps ont un préfixe anti-JSON-hijack
                    data = json.loads(txt)
                    sources = data.get('sources', [])
                    for src in sources:
                        clean = re.sub(r'^webpack://[^/]*/?', '', src)
                        clean = clean.lstrip('./')
                        if clean and not clean.startswith('node_modules'):
                            self._record('/' + clean, 'sourcemap')
                    if sources:
                        self.logger.info(f"   [map] {len(sources)} sources depuis {cand}")
                        self.notes.append(f"Source map exposée : {cand} ({len(sources)} fichiers source).")
                except Exception:
                    pass

    # ══════════════════════════════════════════════════════════════
    #  CANAL 4 : .DS_Store (liste les fichiers d'un dossier)
    # ══════════════════════════════════════════════════════════════

    async def harvest_dsstore(self, dirs: List[str]):
        checked = 0
        for d in (['/'] + list(dirs))[:40]:
            path = re.sub(r'/{2,}', '/', d + '/.DS_Store')
            b, st, _ = await self._get_binary(path)
            if st == 200 and b[:8] == b'\x00\x00\x00\x01Bud1':
                names = self._parse_dsstore(b)
                for n in names:
                    self._record(re.sub(r'/{2,}', '/', d + '/' + n), 'dsstore')
                if names:
                    self.logger.warning(f"   [ds] 🔴 .DS_Store dans {d} → {len(names)} entrées")
                    self.notes.append(f".DS_Store exposé dans {d}.")
            checked += 1

    @staticmethod
    def _parse_dsstore(data: bytes) -> Set[str]:
        """
        Extraction heuristique des noms de fichiers d'un .DS_Store.
        Les noms y sont stockés en UTF-16BE précédés de leur longueur (4 octets).
        """
        names = set()
        # Chercher les motifs : <len:4BE><nom UTF-16BE>
        i = 0
        n = len(data)
        while i < n - 4:
            length = struct.unpack('>I', data[i:i + 4])[0]
            if 1 <= length <= 255 and i + 4 + length * 2 <= n:
                raw = data[i + 4:i + 4 + length * 2]
                try:
                    name = raw.decode('utf-16-be')
                    if name and all(31 < ord(c) < 0xFFFF for c in name) and '.' in name or (name and '/' not in name and len(name) > 1):
                        if re.match(r'^[\w\-. ]{1,100}$', name):
                            names.add(name)
                except Exception:
                    pass
            i += 1
        return names

    # ══════════════════════════════════════════════════════════════
    #  CANAL 5 : ARCHIVES WEB (Wayback + urlscan + OTX)
    # ══════════════════════════════════════════════════════════════

    @staticmethod
    def _is_public_host(netloc: str) -> bool:
        """Faux pour localhost / IP privées (les archives web n'ont rien d'utile)."""
        host = netloc.split(':')[0]
        if host in ('localhost', '127.0.0.1', '::1') or host.endswith('.local'):
            return False
        if re.match(r'^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)', host):
            return False
        return '.' in host   # doit ressembler à un domaine public

    async def harvest_archives(self):
        if not self._is_public_host(self.netloc):
            self.logger.info("   [archives] ignoré (hôte local/privé)")
            return
        import aiohttp
        host = self.netloc
        sources = {
            'wayback': f'http://web.archive.org/cdx/search/cdx?url={host}/*&output=json&collapse=urlkey&fl=original&limit=2000',
            'otx': f'https://otx.alienvault.com/api/v1/indicators/hostname/{host}/url_list?limit=500',
            'urlscan': f'https://urlscan.io/api/v1/search/?q=domain:{host}&size=1000',
        }
        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(timeout=timeout) as s:
            # Wayback
            try:
                async with s.get(sources['wayback']) as r:
                    if r.status == 200:
                        data = await r.json()
                        for row in data[1:]:
                            p = urlparse(row[0]).path
                            if p and p != '/':
                                self._record(p, 'wayback')
            except Exception as e:
                self.logger.debug(f"wayback: {e}")
            # OTX
            try:
                async with s.get(sources['otx']) as r:
                    if r.status == 200:
                        data = await r.json()
                        for item in data.get('url_list', []):
                            p = urlparse(item.get('url', '')).path
                            if p and p != '/':
                                self._record(p, 'otx')
            except Exception as e:
                self.logger.debug(f"otx: {e}")
            # urlscan
            try:
                async with s.get(sources['urlscan']) as r:
                    if r.status == 200:
                        data = await r.json()
                        for res in data.get('results', []):
                            u = res.get('page', {}).get('url', '')
                            p = urlparse(u).path
                            if p and p != '/' and host in u:
                                self._record(p, 'urlscan')
            except Exception as e:
                self.logger.debug(f"urlscan: {e}")

        total = sum(v for k, v in self.channels.items() if k in ('wayback', 'otx', 'urlscan'))
        if total:
            self.logger.info(f"   [archives] {total} URLs historiques récupérées")

    # ══════════════════════════════════════════════════════════════
    #  CANAL 6 : ANALYSE JS (chemins/endpoints embarqués)
    # ══════════════════════════════════════════════════════════════

    async def harvest_js(self, js_files: List[str]):
        # Motifs de chemins/endpoints dans le JS
        patterns = [
            r'["\'`](/[A-Za-z0-9_\-./]+\.[A-Za-z0-9]{1,6})["\'`]',      # /chemin/fichier.ext
            r'["\'`](/(?:api|ajax|rest|graphql|v\d)/[A-Za-z0-9_\-./]+)["\'`]',  # endpoints
            r'(?:fetch|axios\.(?:get|post)|\.open)\(\s*["\'`]([^"\'`]+)["\'`]',  # appels réseau
            r'url\s*:\s*["\'`]([^"\'`]+)["\'`]',
        ]
        for js in js_files[:30]:
            b, st, _ = await self._get_binary(js)
            if st != 200 or not b:
                continue
            txt = b.decode('utf-8', 'replace')
            for pat in patterns:
                for m in re.finditer(pat, txt):
                    val = m.group(1)
                    if val.startswith('/') and ' ' not in val and len(val) < 120:
                        self._record(val, 'js')

    # ══════════════════════════════════════════════════════════════
    #  ORCHESTRATION
    # ══════════════════════════════════════════════════════════════

    async def harvest(self, base: str, known_paths: Optional[Set[str]] = None) -> Dict:
        parsed = urlparse(base if '://' in base else 'http://' + base)
        self.base = f"{parsed.scheme}://{parsed.netloc}"
        self.netloc = parsed.netloc
        known = known_paths or set()

        self.logger.info("🔬 Reconnaissance multi-sources (canaux de fuite)...")

        # Fichiers JS connus (pour source maps + analyse JS)
        js_files = sorted([p for p in known if p.endswith('.js')])
        # Dossiers connus (pour .DS_Store)
        dirs = sorted([p.rstrip('/') for p in known if p.endswith('/')])

        # Lancer les canaux (git en premier : le plus rentable)
        await self.harvest_git()
        await self.harvest_svn()
        await self.harvest_sourcemaps(js_files)
        await self.harvest_dsstore(dirs)
        await self.harvest_js(js_files)
        await self.harvest_archives()

        new_paths = sorted(self.found - known)
        self.logger.info(f"   [+] Recon terminée : {len(self.found)} chemins "
                         f"({len(new_paths)} nouveaux). Canaux : "
                         f"{', '.join(f'{k}={v}' for k, v in self.channels.items()) or 'aucun'}")

        return {
            'paths': sorted(self.found),
            'new_paths': new_paths,
            'channels': self.channels,
            'notes': self.notes,
        }
