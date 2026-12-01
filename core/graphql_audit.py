# core/graphql_audit.py
"""
WOMA — Audit GraphQL (phase 2, étape 3 du cahier « amelioration »).

Détecte, de façon **non destructive**, les faiblesses classiques d'un endpoint
GraphQL :
- introspection activée en production (expose tout le schéma) ;
- absence de limite de profondeur / de coût (risque de déni de service) —
  détectée SANS attaque réelle : une seule requête modérément imbriquée, et on
  observe si le serveur la refuse (limite présente) ou l'exécute (limite absente) ;
- champs sensibles exposés par le schéma (mot de passe, jeton, secret…).

Sécurité : tout passe par le client HTTP de WOMA (Tor si actif) ; la session
d'audit (scan_auth) n'est envoyée qu'à l'hôte cible. Aucune mutation n'est émise.
"""

import json
from typing import Dict, List, Optional
from urllib.parse import urljoin

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

# Requête d'introspection minimale (confirme que l'introspection répond).
_INTROSPECTION = '{"query":"{ __schema { queryType { name } } }"}'

# Introspection ciblée des noms de types/champs (pour repérer les champs sensibles).
_SCHEMA_FIELDS = ('{"query":"{ __schema { types { name fields { name } } } }"}')

# Requête modérément imbriquée (profondeur bornée = 8) : sert UNIQUEMENT à voir si
# une limite de profondeur existe. Ce n'est PAS une attaque DoS (une seule requête).
_DEPTH_PROBE = ('{"query":"{ __schema { types { fields { type { fields { type '
                '{ fields { name } } } } } } } }"}')

_SENSITIVE_FIELD_TOKENS = ('password', 'passwd', 'secret', 'token', 'apikey',
                           'api_key', 'privatekey', 'private_key', 'creditcard',
                           'ssn', 'hash', 'salt')

_COMMON_PATHS = ('', '/graphql', '/api/graphql', '/gql', '/query', '/v1/graphql')


class GraphQLAuditor:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)
        self._hdr = {'Content-Type': 'application/json'}

    async def _post(self, url: str, payload: str):
        return await self.http.post(url, data=payload, headers=self._hdr)

    async def _find_endpoint(self, base: str) -> Optional[str]:
        """Confirme un endpoint GraphQL : un POST `{__typename}` renvoie du JSON
        avec une clé `data` ou `errors` (signature GraphQL). Teste l'URL fournie
        puis quelques chemins courants."""
        probe = '{"query":"{ __typename }"}'
        candidates = [base] + [urljoin(base.rstrip('/') + '/', p.lstrip('/'))
                               for p in _COMMON_PATHS if p]
        seen = set()
        for url in candidates:
            if url in seen:
                continue
            seen.add(url)
            try:
                body, status, _ = await self._post(url, probe)
                if status in (200, 400) and body:
                    data = json.loads(body)
                    if isinstance(data, dict) and ('data' in data or 'errors' in data):
                        return url
            except Exception:
                continue
        return None

    async def audit(self, target: str) -> Dict:
        """Audite l'endpoint GraphQL de `target` (URL complète ou base du site)."""
        try:
            endpoint = await self._find_endpoint(target)
            if not endpoint:
                return {'error': "Aucun endpoint GraphQL détecté (ni à l'URL fournie, "
                                 "ni sur les chemins courants).",
                        'target': target}

            vulns: List[Vulnerability] = []
            introspection_on = False

            # 1) Introspection activée ?
            try:
                body, status, _ = await self._post(endpoint, _INTROSPECTION)
                data = json.loads(body) if body else {}
                if status == 200 and isinstance(data, dict) \
                        and data.get('data', {}).get('__schema'):
                    introspection_on = True
                    vulns.append(Vulnerability(
                        id="GQL-INTROSPECTION",
                        name="Introspection GraphQL activée",
                        description="L'introspection est activée : le schéma complet "
                                    "(types, champs, mutations) est exposé à tout client.",
                        severity=Severity.HIGH, cvss=7.5, url=endpoint,
                        category='graphql_introspection', status_code=status,
                        confidence=0.9,
                        evidence="La requête d'introspection __schema a réussi.",
                        solution="Désactiver l'introspection en production "
                                 "(OWASP API : exposition de la surface d'attaque).",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"],
                    ))
            except Exception:
                pass

            # 2) Champs sensibles dans le schéma (seulement si introspection ON)
            if introspection_on:
                try:
                    body, status, _ = await self._post(endpoint, _SCHEMA_FIELDS)
                    data = json.loads(body) if body else {}
                    names = set()
                    for t in (data.get('data', {}).get('__schema', {}).get('types') or []):
                        for f in (t.get('fields') or []):
                            fn = str(f.get('name', '')).lower()
                            if any(tok in fn for tok in _SENSITIVE_FIELD_TOKENS):
                                names.add(f.get('name'))
                    if names:
                        vulns.append(Vulnerability(
                            id="GQL-SENSITIVE-FIELDS",
                            name="Champs sensibles exposés par le schéma GraphQL",
                            description="Le schéma expose des champs au nom sensible : "
                                        "à vérifier (ne doivent pas être lisibles par un "
                                        "utilisateur non autorisé).",
                            severity=Severity.MEDIUM, cvss=5.3, url=endpoint,
                            category='graphql_sensitive_fields', confidence=0.6,
                            evidence="Champs : " + ', '.join(sorted(names)[:10]),
                            solution="Restreindre l'accès à ces champs par des autorisations "
                                     "au niveau du résolveur.",
                        ))
                except Exception:
                    pass

            # 3) Limite de profondeur / coût (sonde unique, bornée — PAS une attaque)
            try:
                body, status, _ = await self._post(endpoint, _DEPTH_PROBE)
                data = json.loads(body) if body else {}
                errs = json.dumps(data.get('errors', '')).lower() if isinstance(data, dict) else ''
                limited = any(k in errs for k in ('depth', 'maximum', 'too deep',
                                                  'complexity', 'cost', 'exceeds', 'limit'))
                executed = isinstance(data, dict) and bool(data.get('data'))
                if introspection_on and executed and not limited:
                    vulns.append(Vulnerability(
                        id="GQL-NO-DEPTH-LIMIT",
                        name="Absence de limite de profondeur/coût des requêtes GraphQL",
                        description="Une requête imbriquée est exécutée sans être rejetée : "
                                    "aucune limite de profondeur ou de coût ne semble en place "
                                    "(risque de déni de service par requête complexe).",
                        severity=Severity.MEDIUM, cvss=5.3, url=endpoint,
                        category='graphql_no_depth_limit', confidence=0.6,
                        evidence="Requête imbriquée (profondeur ~8) exécutée sans rejet.",
                        solution="Imposer une limite de profondeur et/ou un coût maximal "
                                 "par requête (depth limiting, query cost analysis).",
                    ))
            except Exception:
                pass

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'endpoint': endpoint,
                'introspection': introspection_on,
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()
