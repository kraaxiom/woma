# core/openapi_audit.py
"""
WOMA — Audit d'API à partir d'une description OpenAPI / Swagger.

Objectif (phase 2, étape 1 du cahier « amelioration ») : charger un fichier ou
une URL OpenAPI (v2 Swagger ou v3), en déduire l'inventaire des endpoints et de
leurs paramètres, puis auditer la surface d'API de façon **non destructive**.

Principes de sécurité respectés :
- Lecture seule : on ne sonde QUE les méthodes sûres (GET/HEAD). Aucune écriture
  (POST/PUT/PATCH/DELETE) n'est émise vers la cible — on détecte, on ne modifie pas.
- Anonymisation : tout le trafic passe par le client HTTP de WOMA (donc Tor si
  activé). La session d'audit (scan_auth) n'est jamais envoyée hors de l'hôte cible.
- Anti-faux-positifs : « endpoint sans authentification » n'est signalé que si une
  requête SANS session renvoie réellement un 2xx qui n'est pas une page d'erreur
  d'authentification. Un simple manque de `security` dans le document reste au
  niveau informatif tant qu'il n'est pas confirmé en ligne.
"""

import json
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import yaml  # déjà présent (pyyaml, requirements.txt)

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

# Marqueurs d'échec d'authentification dans un corps renvoyé en 200 (convention
# répandue : l'API répond 200 avec une erreur JSON plutôt qu'un vrai 401/403).
_AUTH_FAIL_MARKERS = (
    'unauthorized', 'unauthenticated', 'invalid token', 'invalid credentials',
    'invalid api key', 'access denied', 'forbidden', 'permission denied',
    'not authenticated', 'authentication failed', 'authentication required',
    'login required', 'veuillez vous connecter', 'non autorisé', 'accès refusé',
)

# Nombre maximal d'endpoints réellement sondés en ligne (reste poli / non abusif).
_MAX_PROBES = 40


class OpenAPIAuditor:
    """Audite une API décrite par un document OpenAPI/Swagger."""

    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    # ------------------------------------------------------------------ #
    #  Chargement et analyse du document
    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_spec(text: str) -> Dict:
        """Charge un document OpenAPI depuis du JSON ou du YAML."""
        text = (text or '').strip()
        if not text:
            raise ValueError("Document OpenAPI vide.")
        # JSON d'abord (strict), puis YAML (surensemble du JSON).
        try:
            return json.loads(text)
        except Exception:
            data = yaml.safe_load(text)
            if not isinstance(data, dict):
                raise ValueError("Document OpenAPI invalide (racine non-objet).")
            return data

    @staticmethod
    def _base_url(spec: Dict, source_url: Optional[str], override: Optional[str]) -> str:
        """Détermine l'URL de base des endpoints.

        Priorité : base fournie explicitement > servers/host du document >
        origine de l'URL d'où le document a été téléchargé."""
        if override:
            return override.rstrip('/')
        # OpenAPI v3 : servers: [{url: ...}]
        servers = spec.get('servers')
        if isinstance(servers, list) and servers:
            u = (servers[0] or {}).get('url', '')
            if u:
                if u.startswith(('http://', 'https://')):
                    return u.rstrip('/')
                if source_url:  # URL relative (ex. "/api/v1")
                    p = urlparse(source_url)
                    return f"{p.scheme}://{p.netloc}{u}".rstrip('/')
        # Swagger v2 : host + basePath + schemes
        host = spec.get('host')
        if host:
            scheme = (spec.get('schemes') or ['https'])[0]
            base_path = spec.get('basePath', '') or ''
            return f"{scheme}://{host}{base_path}".rstrip('/')
        # Repli : origine du document téléchargé
        if source_url:
            p = urlparse(source_url)
            return f"{p.scheme}://{p.netloc}"
        raise ValueError("Impossible de déterminer l'URL de base de l'API "
                         "(ni servers/host dans le document, ni URL source).")

    @staticmethod
    def _global_security(spec: Dict) -> bool:
        """Vrai si le document impose une authentification globale (security à la racine)."""
        sec = spec.get('security')
        return isinstance(sec, list) and len(sec) > 0

    def _extract_endpoints(self, spec: Dict, base_url: str) -> List[Dict]:
        """Construit la liste des endpoints (chemin, méthode, paramètres, sécurité)."""
        endpoints: List[Dict] = []
        paths = spec.get('paths') or {}
        global_sec = self._global_security(spec)
        http_verbs = ('get', 'post', 'put', 'patch', 'delete', 'head', 'options')

        for path, item in paths.items():
            if not isinstance(item, dict):
                continue
            for verb, op in item.items():
                if verb.lower() not in http_verbs or not isinstance(op, dict):
                    continue
                # Sécurité au niveau de l'opération (prime sur la globale ; [] la lève)
                op_sec = op.get('security', None)
                if op_sec is None:
                    secured = global_sec
                else:
                    secured = isinstance(op_sec, list) and len(op_sec) > 0
                params = [p.get('name') for p in (op.get('parameters') or [])
                          if isinstance(p, dict) and p.get('name')]
                endpoints.append({
                    'path': path,
                    'method': verb.upper(),
                    'url': urljoin(base_url + '/', path.lstrip('/')),
                    'secured': bool(secured),
                    'params': params,
                    'has_id_param': self._has_id_param(path, params),
                })
        return endpoints

    @staticmethod
    def _has_id_param(path: str, params: List[str]) -> bool:
        """Repère un identifiant d'objet dans le chemin (candidat BOLA/IDOR)."""
        id_tokens = ('id', 'uid', 'userid', 'user_id', 'uuid', 'guid', 'num', 'key', 'ref')
        lowered = path.lower()
        if any('{' + t in lowered or t + '}' in lowered for t in id_tokens):
            return True
        return any(str(p).lower() in id_tokens for p in params)

    # ------------------------------------------------------------------ #
    #  Audit en ligne (non destructif)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _indicates_auth_failure(body: str) -> bool:
        low = (body or '').lower()
        return any(m in low for m in _AUTH_FAIL_MARKERS)

    async def audit(self, source: str, base_override: Optional[str] = None,
                    probe: bool = True) -> Dict:
        """Charge le document OpenAPI puis audite l'API.

        `source` : URL http(s) du document, ou texte brut du document.
        `base_override` : force l'URL de base de l'API si besoin.
        `probe` : si vrai, teste réellement en ligne les endpoints GET sans session."""
        source_url = None
        text = source
        try:
            if isinstance(source, str) and source.strip().lower().startswith(('http://', 'https://')):
                source_url = source.strip()
                body, status, _ = await self.http.get(source_url)
                if status != 200 or not body.strip():
                    return {'error': f"Document OpenAPI inaccessible (statut {status}).",
                            'source': source_url}
                text = body

            spec = self._parse_spec(text)
            if not isinstance(spec.get('paths'), dict):
                return {'error': "Document chargé mais aucun 'paths' : ce n'est pas "
                                 "un OpenAPI/Swagger exploitable."}
            version = spec.get('openapi') or spec.get('swagger') or 'inconnue'
            base_url = self._base_url(spec, source_url, base_override)
            endpoints = self._extract_endpoints(spec, base_url)

            vulns: List[Vulnerability] = []
            probed = 0
            id_endpoints = []

            for ep in endpoints:
                if ep['has_id_param']:
                    id_endpoints.append(ep)

                # On ne sonde que les GET (lecture seule), et seulement ceux
                # documentés comme NON sécurisés (sinon ce serait attendu).
                if probe and ep['method'] == 'GET' and not ep['secured'] and probed < _MAX_PROBES:
                    probed += 1
                    try:
                        # URL concrète : on neutralise les {param} par une valeur neutre.
                        test_url = self._concretize(ep['url'])
                        body, status, _ = await self.http.get(test_url)
                        if 200 <= status < 300 and not self._indicates_auth_failure(body):
                            vulns.append(Vulnerability(
                                id=f"OPENAPI-NOAUTH-{len(vulns)+1}",
                                name="Endpoint d'API accessible sans authentification",
                                description=(f"L'endpoint {ep['method']} {ep['path']} est "
                                             "documenté sans exigence d'authentification et "
                                             "répond en 2xx sans session."),
                                severity=Severity.HIGH, cvss=7.5, url=test_url,
                                category='api_missing_auth', status_code=status,
                                confidence=0.85,
                                evidence=f"GET sans session → statut {status}, "
                                         f"pas de marqueur d'échec d'authentification.",
                                solution="Exiger une authentification côté serveur sur cet "
                                         "endpoint (OWASP API2:2023 — Broken Authentication).",
                                references=["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"],
                            ))
                    except Exception:
                        continue

            if id_endpoints:
                sample = ', '.join(e['path'] for e in id_endpoints[:6])
                vulns.append(Vulnerability(
                    id="OPENAPI-BOLA-CAND",
                    name="Endpoints exposant un identifiant d'objet (candidats BOLA/IDOR)",
                    description=(f"{len(id_endpoints)} endpoint(s) utilisent un identifiant "
                                 "d'objet dans le chemin. À tester avec deux comptes pour "
                                 "détecter un accès inter-comptes (OWASP API1:2023)."),
                    severity=Severity.INFO, cvss=0.0, url=base_url,
                    category='api_bola_candidate', confidence=0.5,
                    evidence=f"Exemples : {sample}",
                    solution="Lancer « kra idor <url-avec-{id}> --own=<id> --others=<id,id> » "
                             "avec une session d'audit (kra auth) pour confirmer.",
                ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1

            return {
                'source': source_url or 'document fourni',
                'openapi_version': version,
                'base_url': base_url,
                'endpoints_count': len(endpoints),
                'endpoints': endpoints,
                'probed': probed,
                'id_endpoints': len(id_endpoints),
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()

    @staticmethod
    def _concretize(url: str) -> str:
        """Remplace les {paramètres} du chemin par une valeur neutre pour pouvoir
        tester l'endpoint (ex. /users/{id} → /users/1). Valeur anodine, non destructive."""
        import re
        return re.sub(r'\{[^}]+\}', '1', url)
