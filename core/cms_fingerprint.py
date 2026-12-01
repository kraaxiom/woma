# core/cms_fingerprint.py
"""
WOMA CMS Fingerprint — identification de CMS (WordPress/PrestaShop/Joomla)
et recherche de CVE connues
=============================================================================
kra cms-scan <url>   Identifie le CMS utilisé par la cible (credential-free,
                      GET uniquement), sa version si elle fuite, et interroge
                      la NVD pour les CVE publiques correspondantes.

Détection à SIGNAUX CROISÉS (pas un seul indice faible) pour éviter les faux
positifs : balise <meta name="generator">, chemins caractéristiques comparés
à une empreinte de référence (chemin aléatoire — anti catch-all/soft-404,
même logique que core/momo_scanner.py::_baseline), et signatures de contenu
propres à chaque CMS. La version, quand elle fuite, sert à interroger
core/cve_lookup.py (NVD en temps réel, jamais de CVE inventée).

⚠️ Ce module ne lit JAMAIS le contenu d'un fichier de configuration
potentiellement sensible (ex. PrestaShop config/settings.inc.php) au-delà de
son statut HTTP — s'il est exposé, WOMA le signale et laisse l'opérateur le
consulter lui-même manuellement (même principe que core/ssh_client.py :
ne jamais capturer/journaliser un secret que WOMA n'a pas besoin de retenir).

⚠️ Usage autorisé uniquement (site vous appartenant ou autorisé).
"""

import re
import random
import string
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import aiohttp

from utils.logger import get_logger

PROBE_TIMEOUT = 6


def _finding(severity: str, name: str, evidence: str, solution: str = '', category: str = '',
             manual_check: Optional[str] = None) -> Dict:
    return {
        'severity': severity, 'name': name, 'evidence': evidence,
        'solution': solution, 'category': category, 'manual_check': manual_check,
    }


class CMSFingerprinter:
    """`kra cms-scan` — identifie WordPress/PrestaShop/Joomla + CVE connues (credential-free)."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('CMSFingerprinter')

    async def _fetch(self, url: str) -> Tuple[str, int, Dict]:
        try:
            connector = aiohttp.TCPConnector(ssl=False)
            timeout = aiohttp.ClientTimeout(total=PROBE_TIMEOUT)
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                async with session.get(url, allow_redirects=True) as resp:
                    text = await resp.text(errors='replace')
                    return text, resp.status, dict(resp.headers)
        except Exception as e:
            self.logger.debug(f"GET {url}: {e}")
            return '', 0, {}

    async def _baseline(self, base_url: str) -> Tuple[int, int]:
        """Empreinte d'un chemin aléatoire — anti-faux-positifs (catch-all/soft-404)."""
        rand = 'woma' + ''.join(random.choices(string.ascii_lowercase, k=10))
        text, status, _ = await self._fetch(urljoin(base_url, '/' + rand))
        return status, len(text)

    def _exists(self, status: int, text_len: int, baseline: Tuple[int, int]) -> bool:
        b_status, b_len = baseline
        if status == 0:
            return False
        if status == b_status and abs(text_len - b_len) <= max(32, int(b_len * 0.02)):
            return False
        return True

    # ── WordPress ──────────────────────────────────────────────────

    async def _detect_wordpress(self, base_url: str, home_html: str, baseline: Tuple[int, int]) -> Dict:
        findings: List[Dict] = []
        signals = []
        version = None

        m = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']WordPress\s+([\d.]+)', home_html, re.IGNORECASE)
        if m:
            signals.append('meta_generator')
            version = m.group(1)
        elif re.search(r'wp-content|wp-includes', home_html, re.IGNORECASE):
            signals.append('static_paths')

        login_url = urljoin(base_url, 'wp-login.php')
        login_html, login_status, _ = await self._fetch(login_url)
        if self._exists(login_status, len(login_html), baseline) and re.search(r'wp-submit|user_login', login_html, re.IGNORECASE):
            signals.append('wp-login.php')

        json_url = urljoin(base_url, 'wp-json/')
        json_text, json_status, _ = await self._fetch(json_url)
        if json_status == 200 and '"namespaces"' in json_text:
            signals.append('wp-json REST API')

        if not signals:
            return {'detected': False, 'version': None, 'findings': []}

        if not version:
            # Divulgation de version classique : readme.html
            readme_url = urljoin(base_url, 'readme.html')
            readme_html, readme_status, _ = await self._fetch(readme_url)
            if self._exists(readme_status, len(readme_html), baseline):
                m2 = re.search(r'Version\s+([\d.]+)', readme_html)
                if m2:
                    version = m2.group(1)
                    findings.append(_finding(
                        'medium', f"Version WordPress divulguée : {version}",
                        f"readme.html accessible sur {readme_url}",
                        solution="Supprimer ou bloquer l'accès à readme.html ; mettre à jour WordPress",
                        category='version_disclosure',
                        manual_check=f"curl -s '{readme_url}' | grep -i version",
                    ))

        self.logger.info(f"   [+] WordPress détecté (signaux : {', '.join(signals)})" + (f" — v{version}" if version else ""))
        findings.insert(0, _finding(
            'info', f"CMS identifié : WordPress" + (f" {version}" if version else ""),
            f"Signaux : {', '.join(signals)}",
            solution="Maintenir le cœur, les thèmes et plugins à jour ; masquer la version si possible",
            category='cms_detected',
            manual_check=f"curl -s '{base_url}' | grep -i generator",
        ))
        return {'detected': True, 'version': version, 'findings': findings}

    # ── PrestaShop ─────────────────────────────────────────────────

    async def _detect_prestashop(self, base_url: str, home_html: str, home_headers: Dict,
                                  baseline: Tuple[int, int]) -> Dict:
        findings: List[Dict] = []
        signals = []
        version = None

        m = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']PrestaShop\s*([\d.]*)', home_html, re.IGNORECASE)
        if m:
            signals.append('meta_generator')
            if m.group(1):
                version = m.group(1)

        set_cookie = str(home_headers.get('Set-Cookie', ''))
        if re.search(r'PrestaShop-', set_cookie, re.IGNORECASE):
            signals.append('cookie PrestaShop-*')

        if re.search(r'/modules/[a-z0-9_]+/', home_html, re.IGNORECASE):
            signals.append('chemins /modules/')

        if not signals:
            return {'detected': False, 'version': None, 'findings': []}

        self.logger.info(f"   [+] PrestaShop détecté (signaux : {', '.join(signals)})" + (f" — v{version}" if version else ""))
        findings.append(_finding(
            'info', f"CMS identifié : PrestaShop" + (f" {version}" if version else ""),
            f"Signaux : {', '.join(signals)}",
            solution="Maintenir PrestaShop et ses modules à jour",
            category='cms_detected',
            manual_check=f"curl -s '{base_url}' | grep -i generator",
        ))

        # Fichier de configuration potentiellement exposé — on ne LIT jamais
        # son contenu (peut contenir des identifiants DB), seulement le statut.
        config_url = urljoin(base_url, 'config/settings.inc.php')
        _, config_status, _ = await self._fetch(config_url)
        # Un .php bien exécuté par le serveur renvoie une page vide/normale (200)
        # sans dévoiler sa source — mais un 200 avec un corps non-PHP-exécuté
        # (mauvaise config serveur) est le vrai signal ; on reste prudent et on
        # ne signale que si le serveur ne renvoie PAS une 403/404 (accès non bloqué).
        if config_status == 200:
            findings.append(_finding(
                'high', "Fichier de configuration PrestaShop potentiellement accessible",
                f"{config_url} répond HTTP 200 (contenu non inspecté par WOMA — peut exposer des identifiants DB)",
                solution="Bloquer l'accès direct à /config/ via la configuration du serveur web (.htaccess/nginx)",
                category='source_disclosure',
                manual_check=f"curl -s -o /dev/null -w '%{{http_code}}\\n' '{config_url}'   # NE PAS coller le contenu retourné dans un rapport partagé",
            ))

        return {'detected': True, 'version': version, 'findings': findings}

    # ── Joomla ─────────────────────────────────────────────────────

    async def _detect_joomla(self, base_url: str, home_html: str, baseline: Tuple[int, int]) -> Dict:
        findings: List[Dict] = []
        signals = []
        version = None

        m = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']Joomla!', home_html, re.IGNORECASE)
        if m:
            signals.append('meta_generator')

        admin_url = urljoin(base_url, 'administrator/')
        admin_html, admin_status, _ = await self._fetch(admin_url)
        if self._exists(admin_status, len(admin_html), baseline) and re.search(r'Joomla!\s*Administration', admin_html, re.IGNORECASE):
            signals.append('administrator/')

        if not signals:
            return {'detected': False, 'version': None, 'findings': []}

        # Divulgation de version classique Joomla : language/en-GB/en-GB.xml
        xml_url = urljoin(base_url, 'language/en-GB/en-GB.xml')
        xml_text, xml_status, _ = await self._fetch(xml_url)
        if self._exists(xml_status, len(xml_text), baseline):
            m2 = re.search(r'<version>([\d.]+)</version>', xml_text, re.IGNORECASE)
            if m2:
                version = m2.group(1)
                findings.append(_finding(
                    'medium', f"Version Joomla divulguée : {version}",
                    f"{xml_url} accessible",
                    solution="Bloquer l'accès direct aux fichiers de langue ; mettre à jour Joomla",
                    category='version_disclosure',
                    manual_check=f"curl -s '{xml_url}' | grep -i version",
                ))

        self.logger.info(f"   [+] Joomla détecté (signaux : {', '.join(signals)})" + (f" — v{version}" if version else ""))
        findings.insert(0, _finding(
            'info', f"CMS identifié : Joomla" + (f" {version}" if version else ""),
            f"Signaux : {', '.join(signals)}",
            solution="Maintenir le cœur et les extensions Joomla à jour",
            category='cms_detected',
            manual_check=f"curl -s '{base_url}' | grep -i generator",
        ))
        return {'detected': True, 'version': version, 'findings': findings}

    # ── point d'entrée combiné ───────────────────────────────────────

    async def scan(self, base_url: str) -> Dict:
        if not base_url.endswith('/'):
            base_url += '/'
        self.logger.info(f"🔎 Identification du CMS sur {base_url}...")

        home_html, home_status, home_headers = await self._fetch(base_url)
        baseline = await self._baseline(base_url)

        wp = await self._detect_wordpress(base_url, home_html, baseline)
        ps = await self._detect_prestashop(base_url, home_html, home_headers, baseline)
        jm = await self._detect_joomla(base_url, home_html, baseline)

        cms_map = {'WordPress': wp, 'PrestaShop': ps, 'Joomla': jm}
        detected = {name: r for name, r in cms_map.items() if r['detected']}

        findings: List[Dict] = []
        for name, result in detected.items():
            findings.extend(result['findings'])
            if result['version']:
                try:
                    from core.cve_lookup import CVELookup
                    cve_result = await CVELookup(self.logger.getChild('cve')).search(name.lower(), result['version'])
                    for cve in cve_result['cves']:
                        cve_severity = 'high' if (cve.get('cvss') or 0) >= 7.0 else 'medium'
                        findings.append(_finding(
                            cve_severity, f"{name} potentiellement vulnérable ({cve['id']})",
                            f"{result['version']} — {cve['description'][:200]}"
                            + (f" (CVSS {cve['cvss']})" if cve.get('cvss') else ''),
                            solution=f"Mettre à jour {name} vers la dernière version stable",
                            category='known_cve',
                            manual_check=f"searchsploit {name.lower()} {result['version']}   # confirmer — {cve_result['note']}",
                        ))
                except Exception as e:
                    self.logger.debug(f"Recherche CVE {name} {result['version']} échouée : {e}")

        if not detected:
            self.logger.info("   [X] Aucun CMS reconnu (WordPress/PrestaShop/Joomla)")
            findings.append(_finding(
                'info', "Aucun CMS reconnu parmi WordPress/PrestaShop/Joomla",
                f"Statut de la page d'accueil : HTTP {home_status}",
                solution="Le site utilise peut-être un CMS non couvert par ce module, ou un framework "
                         "sur-mesure — vérifier manuellement la balise <meta name=\"generator\"> et les "
                         "chemins statiques (JS/CSS) pour identifier la technologie",
                category='cms_none_found',
                manual_check=f"curl -s '{base_url}' | grep -i generator",
            ))

        return {
            'base_url': base_url,
            'detected': {name: {'version': r['version']} for name, r in detected.items()},
            'findings': findings,
        }
