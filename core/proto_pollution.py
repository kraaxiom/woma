# core/proto_pollution.py
"""
WOMA — Détection de pollution de prototype (prototype pollution).

Classe fréquente sur les applications JavaScript/Node modernes : une entrée
contrôlée par l'attaquant modifie Object.prototype via `__proto__` ou
`constructor.prototype`, ce qui altère le comportement de toute l'application.

Détection **fiable et non destructive** : on injecte un marqueur unique via
`__proto__` (en JSON et en paramètre de requête), puis on relit une réponse
**propre** (sans le marqueur dans ses propres paramètres). Si le marqueur
apparaît malgré tout, c'est que le prototype global a été pollué → confirmé.
Cette méthode évite les faux positifs de simple réflexion de paramètre.

Le marqueur est aléatoire et anodin : aucune donnée n'est altérée durablement
(on ajoute une propriété de test inoffensive, pas d'écrasement de champ métier).
"""

import json
import secrets
from typing import Dict, List
from urllib.parse import urlparse

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient


class ProtoPollutionScanner:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    async def scan(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            key = 'woma_' + secrets.token_hex(5)
            val = 'pp_' + secrets.token_hex(6)
            vulns: List[Vulnerability] = []

            # Référence « propre » AVANT pollution (pour comparaison honnête)
            try:
                clean_before, _, _ = await self.http.get(url)
            except Exception:
                clean_before = ''

            marker_already = val in (clean_before or '')   # ne devrait jamais arriver

            # 1) Pollution via corps JSON (POST)
            polluted_json = False
            try:
                body = json.dumps({"__proto__": {key: val}})
                await self.http.post(url, data=body, headers={'Content-Type': 'application/json'})
                polluted_json = True
            except Exception:
                pass

            # 2) Pollution via paramètre de requête (GET)
            polluted_qs = False
            try:
                sep = '&' if '?' in url else '?'
                await self.http.get(f"{url}{sep}__proto__[{key}]={val}")
                polluted_qs = True
            except Exception:
                pass

            # Relecture « propre » : une requête SANS le marqueur dans ses paramètres.
            # Si le marqueur apparaît ici, le prototype global a été pollué.
            confirmed = False
            evidence = ''
            try:
                clean_after, status, headers = await self.http.get(url)
                hay = (clean_after or '') + ' ' + json.dumps(dict(headers))
                if not marker_already and val in hay:
                    confirmed = True
                    evidence = (f"Après injection de __proto__[{key}]={val}, le marqueur "
                                "réapparaît dans une réponse propre (prototype global pollué).")
            except Exception:
                pass

            if confirmed:
                vulns.append(Vulnerability(
                    id="PROTO-POLLUTION",
                    name="Pollution de prototype (prototype pollution)",
                    description="Une entrée contrôlée modifie Object.prototype via __proto__ : "
                                "le comportement de toute l'application peut être altéré "
                                "(contournement de contrôles, déni de service, voire exécution "
                                "de code selon les gadgets présents).",
                    severity=Severity.HIGH, cvss=8.1, url=url,
                    category='prototype_pollution', confidence=0.85,
                    parameter='__proto__',
                    payload=f'__proto__[{key}]={val}',
                    evidence=evidence,
                    solution="Rejeter les clés __proto__/constructor/prototype à la désérialisation ; "
                             "utiliser Object.create(null) ou Map ; figer Object.prototype ; "
                             "valider le schéma des entrées.",
                    references=["https://portswigger.net/web-security/prototype-pollution"],
                ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'url': url,
                'tested': {'json': polluted_json, 'query': polluted_qs},
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()
