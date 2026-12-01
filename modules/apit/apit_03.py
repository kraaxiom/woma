# modules/apit/apit_03.py
"""
WSTG-APIT-03: Testing API Rate Limiting
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import time
import asyncio
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_APIT_03(BaseModule):
    """
    Module de test du rate limiting des API
    Détecte l'absence de limitation de débit
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing API Rate Limiting"
        self.wstg_id = "WSTG-APIT-03"
        self.description = "Test API rate limiting implementation"

        # Endpoints sensibles au rate limiting
        self.sensitive_endpoints = [
        '/api/login',
        '/api/auth',
        '/api/register',
        '/api/password/reset',
        '/api/forgot-password',
        '/api/otp',
        '/api/2fa',
        '/api/verify',
        '/api/search',
        '/api/export'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du rate limiting
        """
        self.logger.info(f" Scan API Rate Limiting sur {self.target}")

        try:
            # 1. Découvrir les endpoints API
            endpoints = await self._discover_api_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints API trouvés")

            # 2. Tester chaque endpoint
            for endpoint in endpoints:
                await self._test_rate_limiting(endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Brute-force via absence de rate limiting
        """
        self.logger.info(f" Exploitation API Rate Limiting sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'no_rate_limit':
                # Tenter un brute-force basique
                brute = await self._attempt_bruteforce(vuln)

                if brute:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _discover_api_endpoints(self) -> List[str]:
        """
        Découvre les endpoints API
        """
        endpoints = []

        # Ajouter les endpoints sensibles
        for endpoint in self.sensitive_endpoints:
            url = urllib.parse.urljoin(self.target, endpoint)
            endpoints.append(url)

            # Chercher dans le HTML
            try:
                response, status, headers = await self.http.get(self.target)

                import re
                api_patterns = [
                r'href=["\'](/api/[^"\']+)["\']',
                r'src=["\'](/api/[^"\']+)["\']',
                r'fetch\(["\'](/api/[^"\']+)["\']',
                r'axios\.get\(["\'](/api/[^"\']+)["\']'
                ]

                for pattern in api_patterns:
                    matches = re.findall(pattern, response, re.IGNORECASE)
                    for match in matches:
                        full_url = urllib.parse.urljoin(self.target, match)
                        endpoints.append(full_url)

            except Exception as e:
                pass

            return list(set(endpoints))

    async def _test_rate_limiting(self, url: str):
        """
        Teste le rate limiting sur un endpoint
        """
        responses = []
        request_count = 100
        start_time = time.time()

        for i in range(request_count):
            try:
                response, status, headers = await self.http.get(url)
                responses.append({
                'attempt': i+1,
                'status': status,
                'time': time.time() - start_time
                })

                # Vérifier les en-têtes de rate limiting
                rate_headers = {
                'x-ratelimit-limit': 'Rate limit',
                'x-ratelimit-remaining': 'Remaining',
                'x-ratelimit-reset': 'Reset',
                'retry-after': 'Retry after'
                }

                rate_headers_found = []
                for header, desc in rate_headers.items():
                    if header in headers:
                        rate_headers_found.append(f"{desc}: {headers[header]}")

                        if i % 10 == 9: # Pause toutes les 10 requêtes
                            await asyncio.sleep(0.1)

            except Exception as e:
                responses.append({'attempt': i+1, 'error': str(e)})

                # Analyser les résultats
                status_429 = sum(1 for r in responses if r.get('status') == 429)
                success_rate = sum(1 for r in responses if r.get('status') == 200) / request_count

                if status_429 == 0:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-RATE-{len(self.vulnerabilities)+1}",
                    name="Missing API Rate Limiting",
                    description=f"No rate limiting on {url}",
                    severity=Severity.HIGH,
                    cvss=7.5,
                    url=url,
                    category='no_rate_limit',
                    request_count=request_count,
                    success_rate=f"{success_rate:.1%}",
                    rate_headers=rate_headers_found if 'rate_headers_found' in locals() else [],
                    evidence=f"Made {request_count} requests, 0 blocked",
                    solution=self._get_rate_limiting_solution(),
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/03-Testing_API_Rate_Limiting"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

                elif status_429 < request_count * 0.1:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-WEAK-{len(self.vulnerabilities)+1}",
                    name="Weak API Rate Limiting",
                    description=f"Rate limiting too permissive on {url}",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=url,
                    category='weak_rate_limit',
                    request_count=request_count,
                    status_429=status_429,
                    evidence=f"Only {status_429} of {request_count} requests blocked",
                    solution="Reduce rate limit thresholds",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

    async def _attempt_bruteforce(self, vuln: Vulnerability) -> bool:
        """
        Tente un brute-force basique
        """
        url = vuln.url
        passwords = ['password', '123456', 'admin', 'qwerty', 'letmein']

        for password in passwords:
            try:
                data = {'username': 'admin', 'password': password}
                response, status, headers = await self.http.post(url, data=data)

                if 'success' in response.lower() or 'welcome' in response.lower():
                    return True

                    await asyncio.sleep(0.05)

            except Exception as e:
                continue

            return False

    def _get_rate_limiting_solution(self) -> str:
        """
        Retourne la solution pour le rate limiting
        """
        return """
        Pour implémenter un rate limiting efficace:

        1. Par client:
        - Limiter par IP
        - Limiter par utilisateur (si authentifié)
        - Limiter par token API

        2. Seuils:
        - Authentification: 5-10 tentatives par minute
        - API générales: 100-1000 requêtes par minute
        - Endpoints sensibles: plus restrictifs

        3. Réponse:
        - Retourner 429 Too Many Requests
        - Inclure des en-têtes: X-RateLimit-*, Retry-After
        - Informer le client du délai d'attente

        4. Fenêtres:
        - Fixe (par minute/heure)
        - Glissante (plus équitable)
        - Avec burst allowance

        5. Implémentation:
        - Redis pour le comptage distribué
        - Middleware dans l'application
        - API Gateway

        6. Monitoring:
        - Logger les dépassements
        - Alerter sur les abus
        - Bloquer les IP malveillantes
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - API Rate Limiting",
        'steps': [
        f"1. Envoyez 100 requêtes rapides à {vuln.url}",
        "2. Observez les réponses",
        "3. Vérifiez les en-têtes X-RateLimit-*",
        "4. Notez à partir de combien de requêtes vous êtes bloqué",
        "5. Testez avec différentes IP (VPN/proxy)"
        ],
        'tools': f"""
        # Script bash simple
        for i in {{1..100}}; do
        curl -s -o /dev/null -w "%{{http_code}}\\n" {vuln.url} &
        done

        # Avec ab (Apache Bench)
        ab -n 100 -c 10 {vuln.url}

        # Avec siege
        siege -c 10 -r 10 {vuln.url}
        """
        }