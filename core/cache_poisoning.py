# core/cache_poisoning.py
"""
WOMA — Détection d'empoisonnement de cache web (web cache poisoning).

Principe : certaines applications reflètent dans leur réponse des en-têtes
« non clés » (non pris en compte par la clé de cache) comme X-Forwarded-Host.
Si cette réponse est mise en cache, un attaquant peut empoisonner le cache pour
tous les visiteurs.

Détection **non destructive** : on envoie un **canary unique** dans divers
en-têtes non clés et on vérifie s'il est reflété (corps, redirection, en-tête)
ET si la réponse est mise en cache. Le canary étant unique et anodin, aucune
réponse partagée utile n'est réellement empoisonnée.
"""

import secrets
from typing import Dict, List

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

# En-têtes « non clés » fréquemment reflétés.
_UNKEYED_HEADERS = [
    'X-Forwarded-Host', 'X-Forwarded-Scheme', 'X-Forwarded-Server',
    'X-Host', 'X-Forwarded-Port', 'X-Original-URL', 'X-Rewrite-URL',
    'X-Forwarded-Proto', 'Forwarded',
]


def _is_cacheable(headers: Dict) -> (bool, str):
    """Indice de mise en cache (Age, X-Cache: HIT, Cache-Control public/max-age)."""
    low = {k.lower(): str(v) for k, v in (headers or {}).items()}
    signals = []
    if 'age' in low:
        signals.append(f"Age: {low['age']}")
    xc = low.get('x-cache', '') + ' ' + low.get('x-cache-hits', '') + ' ' + low.get('cf-cache-status', '')
    if any(w in xc.lower() for w in ('hit', 'miss')):
        signals.append(f"X-Cache: {xc.strip()}")
    cc = low.get('cache-control', '')
    if 'public' in cc or 'max-age' in cc or 's-maxage' in cc:
        signals.append(f"Cache-Control: {cc}")
    return (len(signals) > 0, ' ; '.join(signals))


class CachePoisoningScanner:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    async def scan(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            vulns: List[Vulnerability] = []
            tested = 0

            # Cacheabilité de base
            try:
                _, _, base_headers = await self.http.get(url)
            except Exception:
                base_headers = {}
            cacheable, cache_sig = _is_cacheable(base_headers)

            for hdr in _UNKEYED_HEADERS:
                canary = 'woma' + secrets.token_hex(6) + '.example'
                value = canary if hdr != 'Forwarded' else f'host={canary}'
                tested += 1
                try:
                    body, status, headers = await self.http.get(url, headers={hdr: value})
                except Exception:
                    continue
                reflected_where = None
                if canary in (body or ''):
                    reflected_where = 'corps de la réponse'
                else:
                    for k, v in (headers or {}).items():
                        if canary in str(v):
                            reflected_where = f"en-tête {k}"
                            break
                if reflected_where:
                    cach2, sig2 = _is_cacheable(headers)
                    is_cacheable = cacheable or cach2
                    sev = Severity.HIGH if is_cacheable else Severity.MEDIUM
                    cvss = 7.5 if is_cacheable else 5.3
                    vulns.append(Vulnerability(
                        id=f"CACHE-POISON-{hdr}",
                        name="Empoisonnement de cache web possible",
                        description=f"L'en-tête non clé « {hdr} » est reflété dans la réponse"
                                    + (" ET la réponse est mise en cache" if is_cacheable else
                                       " (mise en cache à confirmer)") + " : un attaquant pourrait "
                                    "empoisonner le cache pour tous les visiteurs.",
                        severity=sev, cvss=cvss, url=url,
                        category='cache_poisoning',
                        confidence=0.8 if is_cacheable else 0.6,
                        parameter=hdr, payload=f"{hdr}: {value}",
                        evidence=f"Canary reflété dans {reflected_where}."
                                 + (f" Cache : {sig2 or cache_sig}." if is_cacheable else ""),
                        solution="Ne pas refléter les en-têtes non clés ; les inclure dans la clé "
                                 "de cache (Vary) ou les ignorer ; valider l'en-tête Host.",
                        references=["https://portswigger.net/web-security/web-cache-poisoning"],
                    ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'url': url, 'headers_tested': tested, 'cacheable': cacheable,
                'vulnerabilities': vulns, 'summary': summary,
            }
        finally:
            await self.http.close()
