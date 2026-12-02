# core/mass_assignment.py
"""
WOMA — Détection d'affectation en masse (mass assignment) et d'exposition
excessive de données (OWASP API3/API6).

Deux volets :
1. **Exposition excessive de données** (lecture seule) : l'objet renvoyé contient
   des champs sensibles qui ne devraient pas être exposés (role, isAdmin, mot de
   passe, jeton, solde…).
2. **Affectation en masse** : l'API accepte-t-elle des champs non prévus à
   l'écriture ? Par défaut, on se contente de repérer les méthodes d'écriture
   autorisées (candidat). Une sonde d'écriture n'est faite qu'avec `write_probe`
   et avec un champ **anodin unique** (jamais un champ privilégié comme role=admin).

Utilise la session d'audit (kra auth) si elle est active (envoyée au seul hôte
cible). Lecture seule par défaut : respecte le principe « on démontre, on ne
casse pas ».
"""

import json
import secrets
from typing import Dict, List, Optional

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

_SENSITIVE_FIELDS = (
    'password', 'passwd', 'pwd', 'hash', 'salt', 'token', 'secret', 'apikey',
    'api_key', 'role', 'roles', 'isadmin', 'is_admin', 'admin', 'is_staff',
    'is_superuser', 'balance', 'credit', 'ssn', 'creditcard', 'credit_card',
    'verified', 'is_verified', 'permissions', 'privilege', 'privileges',
)


class MassAssignmentScanner:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    @staticmethod
    def _sensitive_in(obj) -> List[str]:
        found = []
        def walk(o, prefix=''):
            if isinstance(o, dict):
                for k, v in o.items():
                    kl = str(k).lower()
                    if any(s == kl or s in kl for s in _SENSITIVE_FIELDS):
                        found.append(str(k))
                    walk(v, prefix)
            elif isinstance(o, list):
                for it in o[:20]:
                    walk(it, prefix)
        walk(obj)
        return sorted(set(found))

    async def scan(self, url: str, method: str = 'PUT', write_probe: bool = False) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            vulns: List[Vulnerability] = []

            # 1) Lire l'objet
            try:
                body, status, headers = await self.http.get(url)
            except Exception as e:
                return {'error': f'Requête impossible : {type(e).__name__}', 'url': url}
            obj = None
            ctype = ''
            for k, v in (headers or {}).items():
                if k.lower() == 'content-type':
                    ctype = v
            if 'json' in ctype.lower():
                try:
                    obj = json.loads(body)
                except Exception:
                    obj = None

            # Exposition excessive de données
            if obj is not None:
                sensibles = self._sensitive_in(obj)
                if sensibles:
                    vulns.append(Vulnerability(
                        id="API-EXCESSIVE-DATA",
                        name="Exposition excessive de données (champs sensibles renvoyés)",
                        description="La réponse expose des champs sensibles qui ne devraient pas "
                                    "être renvoyés au client.",
                        severity=Severity.MEDIUM, cvss=5.3, url=url,
                        category='excessive_data_exposure', confidence=0.7,
                        evidence="Champs : " + ', '.join(sensibles[:12]),
                        solution="Filtrer les champs renvoyés (liste blanche / DTO) ; ne jamais "
                                 "sérialiser l'objet complet.",
                        references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
                    ))

            # 2) Méthodes d'écriture autorisées (candidat mass assignment)
            allow = ''
            try:
                _, _, oh = await self.http.options(url)
                for k, v in (oh or {}).items():
                    if k.lower() == 'allow':
                        allow = v
            except Exception:
                pass
            writable = [m for m in ('PUT', 'PATCH', 'POST') if m in allow.upper()]
            if writable and not write_probe:
                vulns.append(Vulnerability(
                    id="API-MASSASSIGN-CAND",
                    name="Candidat à l'affectation en masse (méthodes d'écriture ouvertes)",
                    description=f"L'endpoint autorise {', '.join(writable)}. À tester : l'API "
                                "accepte-t-elle des champs non prévus (ex. role, isAdmin) ?",
                    severity=Severity.INFO, cvss=0.0, url=url,
                    category='mass_assignment_candidate', confidence=0.5,
                    evidence=f"Allow: {allow}",
                    solution="Vérifier manuellement avec « kra massassign <url> --write » (sonde "
                             "anodine) ; côté serveur, lister explicitement les champs modifiables.",
                ))

            # 3) Sonde d'écriture ANODINE (uniquement si demandé)
            if write_probe and obj is not None and isinstance(obj, dict):
                marker_key = 'woma_probe_' + secrets.token_hex(4)
                marker_val = secrets.token_hex(6)
                payload = dict(obj)
                payload[marker_key] = marker_val
                try:
                    await self.http.request(method.upper(), url,
                                            data=json.dumps(payload),
                                            headers={'Content-Type': 'application/json'})
                    after, _, _ = await self.http.get(url)
                    if marker_val in (after or ''):
                        vulns.append(Vulnerability(
                            id="API-MASSASSIGN",
                            name="Affectation en masse confirmée",
                            description="Un champ non prévu, ajouté à l'écriture, est accepté et "
                                        "persisté : l'API ne filtre pas les propriétés modifiables "
                                        "(un attaquant pourrait injecter role=admin, etc.).",
                            severity=Severity.HIGH, cvss=8.1, url=url,
                            category='mass_assignment', confidence=0.85,
                            parameter=marker_key,
                            evidence="Le champ de test anodin a été accepté et réaffiché.",
                            solution="Côté serveur : liste blanche explicite des champs modifiables.",
                            references=["https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/"],
                        ))
                except Exception:
                    pass

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {'url': url, 'write_probe': write_probe,
                    'vulnerabilities': vulns, 'summary': summary}
        finally:
            await self.http.close()
