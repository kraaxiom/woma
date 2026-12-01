# core/front_audit.py
"""
WOMA — Audit des composants front (phase 3, étapes 1 et 2 du cahier « amelioration »).

Détecte, de façon non intrusive (lecture seule) :
- les bibliothèques JavaScript et leur version, comparées à une base de
  signatures/CVE **embarquée** (`data/signatures/js_cve.json`, style retire.js) ;
- les source maps (.map) laissées en production, qui révèlent le code source ;
- les commentaires sensibles laissés dans le HTML / le JS en ligne.

Anonymisation : tout le trafic passe par le client HTTP de WOMA (Tor si actif).
"""

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

_DB_PATH = Path(__file__).parent.parent / "data" / "signatures" / "js_cve.json"

# Bornes (politesse / mémoire) : nb de scripts téléchargés et taille lue par script.
_MAX_SCRIPTS = 15
_MAX_BYTES = 512 * 1024

_SEV = {'low': Severity.LOW, 'medium': Severity.MEDIUM, 'high': Severity.HIGH,
        'critical': Severity.CRITICAL, 'info': Severity.INFO}

# Commentaires sensibles (dans le HTML ou le JS en ligne).
_SENSITIVE_COMMENT = re.compile(
    r'(?:password|passwd|mot\s*de\s*passe|secret|api[_\-]?key|apikey|token|'
    r'todo\s*:?\s*(?:remove|fix|security|secur)|fixme|hack|backdoor|'
    r'clé\s*api|identifiant)', re.IGNORECASE)


def _parse_version(v: str) -> Tuple[int, ...]:
    """'3.4' → (3,4,0) ; '1.12.1' → (1,12,1). Robuste aux suffixes (-beta)."""
    nums = re.findall(r'\d+', v or '')
    parts = [int(n) for n in nums[:3]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _version_lt(a: str, b: str) -> bool:
    return _parse_version(a) < _parse_version(b)


def _version_ge(a: str, b: str) -> bool:
    return _parse_version(a) >= _parse_version(b)


class FrontAuditor:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)
        self._db = self._load_db()

    @staticmethod
    def _load_db() -> List[Dict]:
        try:
            data = json.loads(_DB_PATH.read_text(encoding='utf-8'))
            return data.get('libraries', [])
        except Exception:
            return []

    # ------------------------------------------------------------------ #
    #  Détection de bibliothèque / version
    # ------------------------------------------------------------------ #
    def _detect(self, text: str) -> List[Tuple[str, str, Dict]]:
        """Retourne [(nom_lib, version, entrée_db)] trouvés dans `text`
        (nom de fichier d'un script OU contenu d'un script)."""
        found = []
        for lib in self._db:
            for pat in lib.get('patterns', []):
                try:
                    m = re.search(pat, text, re.IGNORECASE)
                except re.error:
                    continue
                if m and m.groups():
                    found.append((lib['name'], m.group(1), lib))
                    break
        return found

    def _match_cve(self, lib_name: str, version: str, entry: Dict, url: str) -> List[Vulnerability]:
        vulns = []
        for vd in entry.get('vulnerabilities', []):
            below = vd.get('below')
            at_or_above = vd.get('atOrAbove')
            if below and _version_lt(version, below) and \
                    (not at_or_above or _version_ge(version, at_or_above)):
                cve = vd.get('cve', '')
                vulns.append(Vulnerability(
                    id=f"FRONT-{lib_name.upper()}-{cve or version}",
                    name=f"Bibliothèque front obsolète : {lib_name} {version}",
                    description=f"{lib_name} {version} est concerné par une vulnérabilité "
                                f"connue ({cve}). {vd.get('info', '')}",
                    severity=_SEV.get(vd.get('severity', 'medium'), Severity.MEDIUM),
                    cvss=_cvss_for(vd.get('severity', 'medium')),
                    url=url, category='outdated_js_library',
                    cve=cve if cve and 'xxxxx' not in cve else None,
                    confidence=0.8,
                    evidence=f"{lib_name} v{version} détecté (vulnérable < {below}).",
                    solution=f"Mettre à jour {lib_name} vers une version corrigée (>= {below}).",
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve}"] if cve and 'xxxxx' not in cve else [],
                ))
        return vulns

    # ------------------------------------------------------------------ #
    #  Audit principal
    # ------------------------------------------------------------------ #
    async def audit(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            html, status, _ = await self.http.get(url)
            if status >= 400 or not html:
                return {'error': f"Page inaccessible (statut {status}).", 'url': url}

            vulns: List[Vulnerability] = []
            libs_found = set()

            # 1) Scripts externes
            script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
            inline_scripts = re.findall(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>',
                                        html, re.DOTALL | re.IGNORECASE)

            # a) Détection par nom de fichier (gratuit, pas de téléchargement)
            for src in script_srcs:
                full = urljoin(url, src)
                for name, ver, entry in self._detect(src):
                    key = (name, ver)
                    if key in libs_found:
                        continue
                    libs_found.add(key)
                    vulns.extend(self._match_cve(name, ver, entry, full))

            # b) Détection par contenu pour les scripts dont le nom ne suffit pas
            fetched = 0
            for src in script_srcs:
                if fetched >= _MAX_SCRIPTS:
                    break
                full = urljoin(url, src)
                # Si déjà identifié par le nom, inutile de télécharger
                if any(self._detect(src)):
                    # mais on vérifie quand même le source map (cf. plus bas)
                    pass
                try:
                    body, st, _ = await self.http.get(full)
                    fetched += 1
                    if st >= 400 or not body:
                        continue
                    snippet = body[:_MAX_BYTES]
                    for name, ver, entry in self._detect(snippet[:4000]):  # banniere en tête
                        key = (name, ver)
                        if key in libs_found:
                            continue
                        libs_found.add(key)
                        vulns.extend(self._match_cve(name, ver, entry, full))
                    # Source map référencée dans le JS
                    sm = re.search(r'[#@]\s*sourceMappingURL=([^\s*]+)', snippet)
                    if sm:
                        vulns.append(self._sourcemap_vuln(urljoin(full, sm.group(1).strip())))
                except Exception:
                    continue

            # 2) Source maps référencées directement dans le HTML
            for sm in re.findall(r'[#@]\s*sourceMappingURL=([^\s"\'*]+)', html):
                vulns.append(self._sourcemap_vuln(urljoin(url, sm.strip())))

            # 3) Sonde directe : <bundle>.js.map accessible ? (bornée)
            for src in script_srcs[:_MAX_SCRIPTS]:
                full = urljoin(url, src)
                if not full.lower().endswith('.js'):
                    continue
                map_url = full + '.map'
                try:
                    body, st, _ = await self.http.get(map_url)
                    if st == 200 and ('"sources"' in body or '"mappings"' in body):
                        vulns.append(self._sourcemap_vuln(map_url, confirmed=True))
                except Exception:
                    pass

            # 4) Commentaires sensibles (HTML + JS en ligne)
            comment_hits = set()
            for block in re.findall(r'<!--(.*?)-->', html, re.DOTALL):
                if _SENSITIVE_COMMENT.search(block):
                    comment_hits.add(block.strip()[:80])
            for js in inline_scripts:
                for cm in re.findall(r'//[^\n]*|/\*.*?\*/', js, re.DOTALL):
                    if _SENSITIVE_COMMENT.search(cm):
                        comment_hits.add(cm.strip()[:80])
            if comment_hits:
                vulns.append(Vulnerability(
                    id="FRONT-SENSITIVE-COMMENT",
                    name="Commentaires sensibles exposés côté client",
                    description="Des commentaires au contenu sensible sont servis au navigateur.",
                    severity=Severity.LOW, cvss=3.1, url=url,
                    category='sensitive_comment', confidence=0.5,
                    evidence="Extraits : " + " | ".join(list(comment_hits)[:3]),
                    solution="Retirer les commentaires sensibles des fichiers livrés en production.",
                ))

            # Dédoublonnage des source maps
            vulns = self._dedup(vulns)
            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'url': url,
                'scripts_found': len(script_srcs),
                'scripts_fetched': fetched,
                'libraries': sorted(f"{n} {v}" for (n, v) in libs_found),
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()

    @staticmethod
    def _sourcemap_vuln(map_url: str, confirmed: bool = False) -> Vulnerability:
        return Vulnerability(
            id="FRONT-SOURCEMAP",
            name="Source map (.map) exposée en production",
            description="Un fichier source map est accessible : il révèle le code source "
                        "original (noms de variables, logique, parfois commentaires internes).",
            severity=Severity.LOW, cvss=3.7, url=map_url,
            category='exposed_source_map',
            confidence=0.9 if confirmed else 0.6,
            evidence=("Fichier .map accessible (200, contient 'sources'/'mappings')."
                      if confirmed else "Source map référencée (sourceMappingURL)."),
            solution="Ne pas déployer les fichiers .map en production (ou restreindre leur accès).",
        )

    @staticmethod
    def _dedup(vulns: List[Vulnerability]) -> List[Vulnerability]:
        seen = set()
        out = []
        for v in vulns:
            key = (v.category, v.url, getattr(v, 'cve', None))
            if key in seen:
                continue
            seen.add(key)
            out.append(v)
        return out


def _cvss_for(sev: str) -> float:
    return {'low': 3.1, 'medium': 5.3, 'high': 7.5, 'critical': 9.1}.get(sev, 5.0)
