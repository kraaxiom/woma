# core/cve_lookup.py
"""
WOMA CVE Lookup — recherche de CVE en TEMPS RÉEL (NVD), avec cache et repli
=============================================================================
Remplace les listes de CVE codées en dur (par nature obsolètes dès qu'une
nouvelle CVE sort) par une interrogation live de la base officielle NVD
(nvd.nist.gov). Utilisé par tout module qui détecte une version logicielle
et veut l'enrichir de vraies CVE : `kra ssh-scan` (OpenSSH), `kra panel-scan`
(cPanel), `kra service-scan` (MySQL...).

Fiabilité :
  - Cache local (fichier JSON, TTL 7 jours) : une version logicielle donnée
    ne change pas d'historique CVE d'une minute à l'autre — évite de
    marteler la NVD à chaque scan et de se faire rate-limiter (5 req/30s
    sans clé API).
  - Repli hors-ligne : si la NVD est injoignable/rate-limitée (réseau
    coupé, engagement en zone isolée...), un petit jeu de CVE notoires
    reste disponible plutôt que de ne rien renvoyer — clairement marqué
    comme "hors-ligne, non vérifié en temps réel" dans le résultat.

⚠️ Ne fait AUCUNE requête vers la cible auditée — interroge uniquement la
NVD (service public de référence), comme kra domain-info interroge WHOIS/
crt.sh sans passer par le client HTTP anonymisé (ce n'est pas du trafic
dirigé vers la cible).
"""

import json
import time
from pathlib import Path
from typing import Dict, List, Optional

import aiohttp

from utils.logger import get_logger
from config.paths import OUTPUT_DIR

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = 7 * 24 * 3600          # 7 jours : l'historique CVE d'une vieille version ne change pas
REQUEST_TIMEOUT = 12
CACHE_FILE = OUTPUT_DIR / "cve_cache.json"

# Repli hors-ligne : uniquement si la NVD est injoignable — quelques CVE
# marquantes suffisamment stables/notoires pour rester utiles sans connexion.
# Volontairement TRÈS restreint (contrairement à une "base" figée) : le but
# est de ne pas laisser un audit totalement sans signal, pas de remplacer la
# NVD par une liste qui, elle, deviendrait obsolète.
_OFFLINE_SEED = {
    'openssh': [
        {'id': 'CVE-2024-6387', 'description': "« regreSSHion » — race condition RCE (glibc, signal handler), OpenSSH 8.5p1-9.7p1",
         'cvss': 8.1, 'published': '2024-07-01'},
        {'id': 'CVE-2023-48795', 'description': "Terrapin — troncature de la négociation d'extensions du protocole SSH",
         'cvss': 5.9, 'published': '2023-12-18'},
        {'id': 'CVE-2018-15473', 'description': "Énumération de noms d'utilisateurs valides via un timing d'authentification",
         'cvss': 5.3, 'published': '2018-08-17'},
    ],
    'cpanel': [
        {'id': 'CVE-2021-25286', 'description': "Élévation de privilèges via cpsrvd (versions anciennes de cPanel & WHM)",
         'cvss': 7.8, 'published': '2021-01-25'},
    ],
}


def _finding_note(offline: bool) -> str:
    return ("⚠️ Résultats HORS-LIGNE (NVD injoignable) — non exhaustifs, à confirmer manuellement"
            if offline else "Source : NVD (nvd.nist.gov), en temps réel")


class CVELookup:
    """Recherche de CVE par produit/version — NVD en direct, cache local, repli restreint."""

    def __init__(self, logger=None, api_key: Optional[str] = None):
        self.logger = logger or get_logger().getChild('CVELookup')
        self.api_key = api_key
        self._cache = self._load_cache()

    def _load_cache(self) -> Dict:
        try:
            if CACHE_FILE.exists():
                return json.loads(CACHE_FILE.read_text(encoding='utf-8'))
        except Exception as e:
            self.logger.debug(f"Cache CVE illisible, ignoré : {e}")
        return {}

    def _save_cache(self):
        try:
            CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
            CACHE_FILE.write_text(json.dumps(self._cache, ensure_ascii=False, indent=2), encoding='utf-8')
        except Exception as e:
            self.logger.debug(f"Écriture cache CVE échouée : {e}")

    async def search(self, product: str, version: str, max_results: int = 5) -> Dict:
        """
        Renvoie {'cves': [...], 'offline': bool, 'note': str}. Chaque CVE :
        {'id', 'description', 'cvss', 'published'}.
        """
        key = f"{product.lower()}:{version}"
        cached = self._cache.get(key)
        if cached and (time.time() - cached.get('fetched_at', 0)) < CACHE_TTL:
            return {'cves': cached['cves'], 'offline': False, 'note': _finding_note(False) + ' (cache)'}

        try:
            cves = await self._query_nvd(product, version, max_results)
            self._cache[key] = {'fetched_at': time.time(), 'cves': cves}
            self._save_cache()
            return {'cves': cves, 'offline': False, 'note': _finding_note(False)}
        except Exception as e:
            self.logger.warning(f"NVD injoignable ({e}) — repli sur le jeu hors-ligne restreint")
            offline_cves = _OFFLINE_SEED.get(product.lower(), [])
            return {'cves': offline_cves[:max_results], 'offline': True, 'note': _finding_note(True)}

    async def _query_nvd(self, product: str, version: str, max_results: int) -> List[Dict]:
        params = {
            'keywordSearch': f"{product} {version}",
            'resultsPerPage': str(max_results),
        }
        headers = {'apiKey': self.api_key} if self.api_key else {}
        async with aiohttp.ClientSession() as session:
            async with session.get(NVD_API_URL, params=params, headers=headers,
                                    timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"NVD a répondu {resp.status} (rate-limit probable sans clé API)")
                data = await resp.json()

        cves = []
        for item in data.get('vulnerabilities', [])[:max_results]:
            cve = item.get('cve', {})
            descriptions = cve.get('descriptions', [])
            desc = next((d['value'] for d in descriptions if d.get('lang') == 'en'), '') or (descriptions[0]['value'] if descriptions else '')

            cvss = None
            metrics = cve.get('metrics', {})
            for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
                if metrics.get(key):
                    cvss = metrics[key][0]['cvssData'].get('baseScore')
                    break

            cves.append({
                'id': cve.get('id', '?'),
                'description': desc[:300],
                'cvss': cvss,
                'published': (cve.get('published') or '')[:10],
            })
        return cves
