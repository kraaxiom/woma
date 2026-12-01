# modules/apit/apit_04.py
"""
WSTG-APIT-04: Testing API Authentication
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
import base64
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

# Beaucoup d'API renvoient 200 même en cas d'échec d'authentification, avec
# le vrai statut porté par le corps JSON ("status":"error"/"unauthorized")
# plutôt que par le code HTTP — un simple `status == 200` déclare alors à
# tort un "bypass d'authentification". On exige l'absence de ces marqueurs
# de refus dans le corps avant de conclure à un vrai contournement.
_AUTH_FAILURE_MARKERS = (
    'unauthorized', 'unauthenticated', 'invalid token', 'invalid credentials',
    'invalid api key', 'invalid_token', 'access denied', 'access_denied',
    'forbidden', 'permission denied', 'not authenticated', 'authentication failed',
    'authentication required', 'auth required', 'token expired', 'expired token',
    '"error"', "'error'", 'error_code', 'errorcode',
)

class WSTG_APIT_04(BaseModule):
    """
    Module de test de l'authentification des API
    Détecte les faiblesses dans les mécanismes d'auth API
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing API Authentication"
        self.wstg_id = "WSTG-APIT-04"
        self.description = "Test API authentication mechanisms"

        # Mécanismes d'authentification
        self.auth_mechanisms = [
        {
        'name': 'Basic Auth',
        'header': 'Authorization',
        'pattern': r'Basic\s+([A-Za-z0-9+/=]+)',
        'test': self._test_basic_auth
        },
        {
        'name': 'Bearer Token',
        'header': 'Authorization',
        'pattern': r'Bearer\s+([A-Za-z0-9\-._~+/]+=*)',
        'test': self._test_bearer_token
        },
        {
        'name': 'API Key',
        'header': 'X-API-Key',
        'pattern': r'^[A-Za-z0-9\-_]+$',
        'test': self._test_api_key
        },
        {
        'name': 'JWT',
        'header': 'Authorization',
        'pattern': r'Bearer\s+(eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+)',
        'test': self._test_jwt
        }
        ]

        # Endpoints sensibles
        self.sensitive_endpoints = [
        '/api/admin',
        '/api/users',
        '/api/user/profile',
        '/api/settings',
        '/api/config',
        '/api/data',
        '/api/private'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de l'authentification API
        """
        self.logger.info(f" Scan API Authentication sur {self.target}")

        try:
            # 1. Découvrir les endpoints API
            api_endpoints = await self._discover_api_endpoints()
            self.logger.info(f" {len(api_endpoints)} endpoints API trouvés")

            # 2. Tester l'authentification sur chaque endpoint
            for endpoint in api_endpoints:
                await self._test_endpoint_auth(endpoint)

                # 3. Analyser les tokens trouvés
                await self._analyze_auth_tokens()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement d'authentification
        """
        self.logger.info(f" Exploitation API Authentication sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_auth':
                # Tenter de contourner l'auth
                bypassed = await self._attempt_auth_bypass(vuln)

                if bypassed:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _discover_api_endpoints(self) -> List[str]:
        """
        Découvre les endpoints API
        """
        endpoints = []

        for endpoint in self.sensitive_endpoints:
            url = urllib.parse.urljoin(self.target, endpoint)
            endpoints.append(url)

            return endpoints

    async def _test_endpoint_auth(self, url: str):
        """
        Teste l'authentification sur un endpoint
        """
        results = {}

        # 1. Test sans authentification
        try:
            response, status, headers = await self.http.get(url)
            results['no_auth'] = {'status': status, 'length': len(response)}
        except Exception as e:
            results['no_auth'] = {'error': str(e)}

            # 2. Test avec différents mécanismes
            for mechanism in self.auth_mechanisms:
                await mechanism['test'](url, results)

                # 3. Analyser les résultats
                if results.get('no_auth', {}).get('status') == 200:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-NOAUTH-{len(self.vulnerabilities)+1}",
                    name="API Endpoint Without Authentication",
                    description=f"Endpoint {url} accessible without authentication",
                    severity=Severity.CRITICAL,
                    cvss=9.5,
                    url=url,
                    category='weak_auth',
                    evidence=f"GET {url} returned {results['no_auth']['status']}",
                    solution=self._get_auth_solution(),
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/04-Testing_API_Authentication"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

    @staticmethod
    def _looks_authenticated(status: int, response: str) -> bool:
        """Vrai seulement si `status` vaut 200 ET que le corps ne contient
        aucun marqueur d'échec d'authentification — beaucoup d'API renvoient
        200 avec un message d'erreur JSON plutôt qu'un vrai code HTTP 401/403,
        ce qui produirait sinon un faux positif "auth contournée"."""
        if status != 200:
            return False
        low = (response or '').lower()
        return not any(marker in low for marker in _AUTH_FAILURE_MARKERS)

    async def _test_basic_auth(self, url: str, results: Dict):
        """
        Teste l'authentification Basic
        """
        # Test avec credentials vides
        auth = base64.b64encode(b':').decode()
        headers = {'Authorization': f'Basic {auth}'}

        try:
            response, status, headers_resp = await self.http.get(url, headers=headers)
            results['basic_empty'] = {'status': status}

            if self._looks_authenticated(status, response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-BASIC-{len(self.vulnerabilities)+1}",
                name="Weak Basic Authentication",
                description="Empty credentials accepted",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='weak_auth',
                evidence="Empty credentials returned 200 sans marqueur d'échec",
                solution="Reject empty credentials",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

        # Test avec credentials par défaut
        default_creds = [('admin', 'admin'), ('admin', 'password'), ('root', 'root')]

        for username, password in default_creds:
            auth = base64.b64encode(f'{username}:{password}'.encode()).decode()
            headers = {'Authorization': f'Basic {auth}'}

            try:
                response, status, _ = await self.http.get(url, headers=headers)
                if self._looks_authenticated(status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-DEF-{len(self.vulnerabilities)+1}",
                    name="Default Credentials Accepted",
                    description=f"Default credentials {username}/{password} accepted",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=url,
                    category='weak_auth',
                    evidence=f"Login with {username}/{password} successful",
                    solution="Change all default credentials",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _test_bearer_token(self, url: str, results: Dict):
        """
        Teste l'authentification Bearer
        """
        # Test avec token vide
        headers = {'Authorization': 'Bearer '}

        try:
            response, status, _ = await self.http.get(url, headers=headers)
            if self._looks_authenticated(status, response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-BEARER-{len(self.vulnerabilities)+1}",
                name="Weak Bearer Authentication",
                description="Empty Bearer token accepted",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='weak_auth',
                evidence="Empty token returned 200 sans marqueur d'échec",
                solution="Reject empty tokens",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

        # Test avec token invalide
        headers = {'Authorization': 'Bearer invalid_token_123'}

        try:
            response, status, _ = await self.http.get(url, headers=headers)
            if self._looks_authenticated(status, response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-INVALID-{len(self.vulnerabilities)+1}",
                name="Invalid Token Accepted",
                description="Invalid Bearer token accepted",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='weak_auth',
                evidence="Invalid token returned 200 sans marqueur d'échec",
                solution="Validate all tokens properly",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_api_key(self, url: str, results: Dict):
        """
        Teste l'authentification par API Key
        """
        # Test avec clé vide
        headers = {'X-API-Key': ''}

        try:
            response, status, _ = await self.http.get(url, headers=headers)
            if self._looks_authenticated(status, response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-KEY-{len(self.vulnerabilities)+1}",
                name="Empty API Key Accepted",
                description="Empty API key accepted",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='weak_auth',
                evidence="Empty key returned 200 sans marqueur d'échec",
                solution="Reject empty API keys",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

        # Test avec clé invalide
        headers = {'X-API-Key': 'invalid_key_123'}

        try:
            response, status, _ = await self.http.get(url, headers=headers)
            if self._looks_authenticated(status, response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-KEYINV-{len(self.vulnerabilities)+1}",
                name="Invalid API Key Accepted",
                description="Invalid API key accepted",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='weak_auth',
                evidence="Invalid key returned 200 sans marqueur d'échec",
                solution="Validate API keys properly",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_jwt(self, url: str, results: Dict):
        """
        Teste l'authentification JWT
        """
        # JWT invalide
        invalid_jwts = [
        'eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.',
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ',
        'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4iLCJpYXQiOjE1MTYyMzkwMjJ9.'
        ]

        for jwt in invalid_jwts:
            headers = {'Authorization': f'Bearer {jwt}'}

            try:
                response, status, _ = await self.http.get(url, headers=headers)
                if self._looks_authenticated(status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-JWT-{len(self.vulnerabilities)+1}",
                    name="Invalid JWT Accepted",
                    description="Invalid JWT token accepted",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=url,
                    category='weak_auth',
                    evidence=f"Invalid JWT returned {status}",
                    solution="Validate JWT signatures properly",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _analyze_auth_tokens(self):
        """
        Analyse les tokens d'authentification trouvés
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher des tokens dans la réponse
            import re
            token_patterns = [
            (r'eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+', 'JWT'),
            (r'[A-Za-z0-9+/]{20,}={0,2}', 'Base64 token'),
            (r'Bearer\s+([A-Za-z0-9\-._~+/]+=*)', 'Bearer token'),
            (r'api[_-]key["\']?\s*[:=]\s*["\']?([A-Za-z0-9\-_]+)["\']?', 'API Key')
            ]

            for pattern, token_type in token_patterns:
                matches = re.findall(pattern, response, re.IGNORECASE)
                for match in matches:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-TOKEN-{len(self.vulnerabilities)+1}",
                    name="Token Exposure",
                    description=f"Potential {token_type} exposed in page",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='token_exposure',
                    token_type=token_type,
                    token_preview=match[:50],
                    evidence=f"Found {token_type}: {match[:100]}",
                    solution="Never expose tokens in client-side code",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _attempt_auth_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente un contournement d'authentification
        """
        url = vuln.url

        # Essayer différentes techniques
        techniques = [
        {'headers': {'Authorization': 'Bearer admin'}},
        {'headers': {'X-API-Key': 'admin'}},
        {'headers': {'Authorization': 'Basic YWRtaW46YWRtaW4='}},
        {'cookies': {'admin': 'true'}},
        {'params': {'admin': 'true'}}
        ]

        for technique in techniques:
            try:
                if 'headers' in technique:
                    response, status, _ = await self.http.get(url, headers=technique['headers'])
                elif 'cookies' in technique:
                    response, status, _ = await self.http.get(url, cookies=technique['cookies'])
                elif 'params' in technique:
                    response, status, _ = await self.http.get(url, params=technique['params'])
                else:
                    response, status, _ = await self.http.get(url)

                    if status == 200 and 'admin' in response.lower():
                        return True

            except Exception as e:
                continue

            return False

    def _get_auth_solution(self) -> str:
        """
        Retourne la solution pour l'authentification API
        """
        return """
        Pour sécuriser l'authentification API:

        1. Exiger une authentification:
        - Tous les endpoints sensibles doivent être protégés
        - Pas d'accès sans authentification valide

        2. Mécanismes robustes:
        - Utiliser OAuth2 ou JWT avec signatures fortes
        - Éviter Basic Auth (sauf en HTTPS)
        - Clés API longues et aléatoires

        3. Validation:
        - Vérifier la validité des tokens
        - Vérifier l'expiration
        - Vérifier les signatures

        4. Protection:
        - Rate limiting sur les tentatives d'auth
        - Journaliser les échecs
        - Bloquer les IP suspectes

        5. Stockage:
        - Ne pas exposer les tokens côté client
        - Tokens en mémoire uniquement
        - Rotation régulière des clés

        6. Bonnes pratiques:
        - HTTPS obligatoire
        - Tokens à durée limitée
        - Refresh tokens pour longue durée
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - API Authentication",
        'steps': [
        f"1. Testez l'accès sans auth: curl {vuln.url}",
        "2. Testez avec des credentials vides",
        "3. Testez avec des tokens invalides",
        "4. Testez des credentials par défaut",
        "5. Vérifiez les en-têtes d'authentification"
        ],
        'tools': f"""
        # Test sans auth
        curl {vuln.url}

        # Test Basic Auth
        curl -u admin:admin {vuln.url}
        curl -H "Authorization: Basic YWRtaW46YWRtaW4=" {vuln.url}

        # Test Bearer
        curl -H "Authorization: Bearer invalid_token" {vuln.url}

        # Test API Key
        curl -H "X-API-Key: invalid" {vuln.url}

        # Test JWT (jwt.io pour décoder)
        echo "TOKEN" | cut -d. -f2 | base64 -d
        """
        }