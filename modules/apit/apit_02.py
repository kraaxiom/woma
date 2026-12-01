# modules/apit/apit_02.py
"""
WSTG-APIT-02: Testing REST API
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_APIT_02(BaseModule):
    """
    Module de test des API REST
    Détecte les vulnérabilités courantes dans les API REST
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing REST API"
        self.wstg_id = "WSTG-APIT-02"
        self.description = "Test REST API endpoints for vulnerabilities"

        # Endpoints API courants
        self.api_endpoints = [
        '/api',
        '/api/v1',
        '/api/v2',
        '/api/v3',
        '/rest',
        '/rest/v1',
        '/rest/v2',
        '/service',
        '/services',
        '/data',
        '/api/data',
        '/users',
        '/api/users',
        '/products',
        '/api/products',
        '/orders',
        '/api/orders'
        ]

        # Méthodes HTTP à tester
        self.http_methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

        # En-têtes API courants
        self.api_headers = [
        'X-API-Key',
        'X-API-Token',
        'Authorization',
        'X-Auth-Token',
        'API-Key',
        'API-Token',
        'X-API-Version',
        'Accept: application/json',
        'Content-Type: application/json'
        ]

        # Fichiers de documentation
        self.docs_files = [
        '/swagger',
        '/swagger.json',
        '/swagger.yaml',
        '/api-docs',
        '/docs',
        '/redoc',
        '/openapi.json',
        '/openapi.yaml',
        '/rapidoc'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des API REST
        """
        self.logger.info(f" Scan REST API sur {self.target}")

        try:
            # 1. Découvrir les endpoints API
            endpoints = await self._discover_api_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints API trouvés")

            # 2. Tester chaque endpoint
            for endpoint in endpoints:
                await self._test_api_endpoint(endpoint)

                # 3. Chercher la documentation
                await self._find_api_documentation()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Accès non autorisé aux API
        """
        self.logger.info(f" Exploitation REST API sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'api_exposure':
                # Tenter d'accéder à l'API sans authentification
                accessed = await self._attempt_api_access(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _discover_api_endpoints(self) -> List[Dict]:
        """
        Découvre les endpoints API
        """
        endpoints = []

        for endpoint in self.api_endpoints:
            url = urllib.parse.urljoin(self.target, endpoint)

            for method in ['GET', 'OPTIONS']:
                try:
                    response, status, headers = await self.http.request(method, url)

                    if status != 404:
                        endpoints.append({
                        'url': url,
                        'status': status,
                        'method': method,
                        'content_type': headers.get('content-type', '')
                        })

                except Exception as e:
                    continue

        return endpoints

    async def _test_api_endpoint(self, endpoint: Dict):
        """
        Teste un endpoint API
        """
        url = endpoint['url']
        issues = []

        # 1. Tester différentes méthodes HTTP
        for method in self.http_methods:
            try:
                response, status, headers = await self.http.request(method, url)

                if status not in [404, 405]:
                    if method not in ['GET', 'OPTIONS']:
                        issues.append(f"Method {method} allowed (status {status})")

            except Exception as e:
                continue

        # 2. Tester l'authentification — beaucoup d'API renvoient 200 avec un
        # corps d'erreur JSON plutôt qu'un vrai 401/403 ; exiger l'absence de
        # marqueur d'échec évite de déclarer à tort "aucune authentification requise".
        try:
            response, status, headers = await self.http.get(url)
            if status == 200 and not self._indicates_auth_failure(response):
                issues.append("No authentication required")

                # Tester avec en-têtes d'auth vides
                for header in ['Authorization', 'X-API-Key', 'X-Auth-Token']:
                    headers_auth = {header: ''}
                    response, status, _ = await self.http.get(url, headers=headers_auth)
                    if status == 200 and not self._indicates_auth_failure(response):
                        issues.append(f"Empty {header} accepted")

        except Exception as e:
            pass

        # 3. Vérifier le type de contenu
        try:
            response, status, headers = await self.http.get(url)
            content_type = headers.get('content-type', '')

            if 'json' not in content_type and 'xml' not in content_type:
                issues.append(f"Unexpected content type: {content_type}")

        except Exception as e:
            pass

        if issues:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-ENDPOINT-{len(self.vulnerabilities)+1}",
            name="REST API Issues",
            description=f"API endpoint {url} has security issues",
            severity=Severity.HIGH,
            cvss=7.5,
            url=url,
            category='api_exposure',
            issues=issues,
            evidence='\n'.join(issues),
            solution=self._get_rest_api_solution(),
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-Testing_REST_API"
            ]
            )
            self.vulnerabilities.append(vuln)

    @staticmethod
    def _indicates_auth_failure(response: str) -> bool:
        """Vrai si le corps contient un marqueur d'échec d'auth malgré un
        statut 200 (convention API répandue : erreur en JSON, pas en HTTP)."""
        low = (response or '').lower()
        markers = ('unauthorized', 'unauthenticated', 'invalid token', 'invalid credentials',
                   'invalid api key', 'access denied', 'forbidden', 'permission denied',
                   'not authenticated', 'authentication failed', 'authentication required')
        return any(m in low for m in markers)

    async def _find_api_documentation(self):
        """
        Cherche les fichiers de documentation API
        """
        for doc in self.docs_files:
            url = urllib.parse.urljoin(self.target, doc)

            try:
                response, status, headers = await self.http.get(url)

                if await self.looks_found(url, status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-DOC-{len(self.vulnerabilities)+1}",
                    name="API Documentation Exposed",
                    description=f"API documentation found at {doc}",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=url,
                    category='api_documentation',
                    evidence=f"Documentation accessible at {url}",
                    solution="Restrict access to API documentation",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_api_access(self, vuln: Vulnerability) -> bool:
        """
        Tente d'accéder à l'API
        """
        url = vuln.url

        try:
            response, status, headers = await self.http.get(url)
            return status == 200 and len(response) > 0
        except:
            return False

    def _get_rest_api_solution(self) -> str:
        """
        Retourne la solution pour les API REST
        """
        return """
        Pour sécuriser les API REST:

        1. Authentification:
        - Exiger une authentification pour tous les endpoints
        - Utiliser des tokens JWT ou OAuth2
        - Valider les tokens à chaque requête

        2. Autorisation:
        - Vérifier les droits pour chaque action
        - Implémenter le principe du moindre privilège
        - Valider les IDs des ressources

        3. Méthodes HTTP:
        - Désactiver les méthodes inutiles (PUT, DELETE si non utilisées)
        - Valider les méthodes autorisées

        4. Validation des entrées:
        - Valider tous les paramètres
        - Échapper les sorties
        - Utiliser des schémas de validation

        5. Rate Limiting:
        - Limiter le nombre de requêtes par client
        - Implémenter des quotas

        6. Documentation:
        - Protéger la documentation par authentification
        - Ne pas exposer d'informations sensibles
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - REST API",
        'steps': [
        f"1. Accédez à l'API: {vuln.url}",
        "2. Testez différentes méthodes HTTP avec curl",
        "3. Essayez d'accéder sans authentification",
        "4. Testez des IDs hors limites (/users/999999)",
        "5. Vérifiez les en-têtes de réponse"
        ],
        'tools': f"""
        # Test GET
        curl -I {vuln.url}

        # Test autres méthodes
        curl -X OPTIONS {vuln.url}
        curl -X POST -d '{{"test":"data"}}' -H "Content-Type: application/json" {vuln.url}

        # Test sans auth
        curl {vuln.url}/admin

        # Test IDOR
        curl {vuln.url}/users/2
        """
        }