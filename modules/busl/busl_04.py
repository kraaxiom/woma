# modules/busl/busl_04.py
"""
WSTG-BUSL-04: Test Process Timing
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import time
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import statistics

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_BUSL_04(BaseModule):
    """
    Module de test des temporisations de processus
    Détecte les race conditions et les fuites via timing
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Process Timing"
        self.wstg_id = "WSTG-BUSL-04"
        self.description = "Test process timing and race conditions"

        # Endpoints sensibles aux race conditions
        self.race_endpoints = [
        '/api/order',
        '/checkout',
        '/payment',
        '/transfer',
        '/withdraw',
        '/coupon/redeem',
        '/voucher/apply',
        '/inventory/update',
        '/stock/decrease',
        '/balance/update'
        ]

        # Opérations concurrentes
        self.concurrent_operations = [
        ('POST', 'order', {'quantity': 1}),
        ('POST', 'payment', {'amount': 10}),
        ('POST', 'redeem', {'code': 'DISCOUNT'}),
        ('POST', 'update', {'stock': 1}),
        ('POST', 'transfer', {'amount': 5})
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des temporisations
        """
        self.logger.info(f" Scan Process Timing sur {self.target}")

        try:
            # 1. Tester les race conditions
            await self._test_race_conditions()

            # 2. Tester les timeouts
            await self._test_timeouts()

            # 3. Tester les délais de traitement
            await self._test_processing_delays()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Race condition
        """
        self.logger.info(f" Exploitation Process Timing sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'race_condition':
                # Tenter d'exploiter la race condition
                exploited = await self._attempt_race_exploit(vuln)

                if exploited:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_race_conditions(self):
        """
        Teste les race conditions
        """
        for endpoint_path in self.race_endpoints:
            url = urllib.parse.urljoin(self.target, endpoint_path)

            for method, operation, data in self.concurrent_operations:
                if method == 'POST':
                    await self._test_concurrent_posts(url, data, operation)

    async def _test_concurrent_posts(self, url: str, data: Dict, operation: str):
        """
        Teste les posts concurrents
        """
        async def make_request():
            try:
                start = time.time()
                response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
                end = time.time()
                return {
                'status': status,
                'time': end - start,
                'response_length': len(response)
                }
            except Exception as e:
                return {'error': str(e)}

        # Lancer 10 requêtes concurrentes
        tasks = [make_request() for i in range(10)]
        results = await asyncio.gather(*tasks)

        # Analyser les résultats
        statuses = [r['status'] for r in results if 'status' in r]
        times = [r['time'] for r in results if 'time' in r]

        if len(set(statuses)) > 1 or len(set([r.get('response_length', 0) for r in results if 'response_length' in r])) > 1:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-RACE-{len(self.vulnerabilities)+1}",
            name="Potential Race Condition",
            description=f"Concurrent requests to {url} show inconsistent results",
            severity=Severity.HIGH,
            cvss=7.5,
            url=url,
            category='race_condition',
            operation=operation,
            evidence=f"{len(set(statuses))} different status codes, {statistics.stdev(times) if len(times)>1 else 0:.3f}s std dev",
            solution="Implement proper locking mechanisms and atomic operations",
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/04-Test_Process_Timing"
            ]
            )
            self.vulnerabilities.append(vuln)

    async def _test_timeouts(self):
        """
        Teste les timeouts de session et de requête
        """
        # Tester le timeout de session
        session_timeout = await self._test_session_timeout()

        if session_timeout and session_timeout > 3600: # Plus d'une heure
            vuln = Vulnerability(
            id=f"{self.wstg_id}-TIMEOUT-{len(self.vulnerabilities)+1}",
            name="Excessive Session Timeout",
            description=f"Session timeout of {session_timeout}s is too long",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=self.target,
            category='timeout_issue',
            timeout=session_timeout,
            evidence=f"Session valid for {session_timeout} seconds",
            solution="Reduce session timeout to 15-30 minutes",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_session_timeout(self) -> Optional[int]:
        """
        Teste le timeout de session
        """
        try:
            # Obtenir une session
            login_url = urllib.parse.urljoin(self.target, '/login')
            data = {'username': 'test', 'password': 'test'}
            response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

            if 'set-cookie' not in headers:
                return None

            cookie = headers['set-cookie'].split(';')[0]

            # Attendre
            for delay in [300, 600, 1800, 3600]:
                await asyncio.sleep(1) # Simulé
                response, status, headers = await asyncio.wait_for(
                self.http.get(
                self.target,
                headers={'Cookie': cookie}
                ), timeout=5)

                if 'login' in response.lower():
                    return delay

            return 3600

        except Exception as e:
            return None

    async def _test_processing_delays(self):
        """
        Teste les délais de traitement pour les fuites d'information
        """
        login_url = urllib.parse.urljoin(self.target, '/login')

        # Test timing pour différents utilisateurs
        users = ['admin', 'nonexistent123', 'test', 'root']
        self.timing_data = {}

        for user in users:
            timings = []
            for i in range(5):
                start = time.time()
                data = {'username': user, 'password': 'wrongpass'}
                try:
                    await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)
                except Exception:
                    pass
                end = time.time()
                timings.append(end - start)

            avg_time = statistics.mean(timings)
            self.timing_data[user] = avg_time

        # Analyser les différences
        times = list(self.timing_data.values())
        if max(times) - min(times) > 0.5: # Différence de 500ms
            vuln = Vulnerability(
            id=f"{self.wstg_id}-TIMING-{len(self.vulnerabilities)+1}",
            name="Information Leak via Timing",
            description="Login timing varies between users, enabling enumeration",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=login_url,
            category='timing_leak',
            evidence=f"Timing differences: {self.timing_data}",
            solution="Implement constant-time authentication",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _attempt_race_exploit(self, vuln: Vulnerability) -> bool:
        """
        Tente d'exploiter une race condition
        """
        url = vuln.url

        # Tenter de doubler une action
        tasks = [self.http.post(url, data={'quantity': 1}) for i in range(20)]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Vérifier si on a réussi à dépasser une limite
        # (analyse spécifique selon le contexte)
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Identifiez l'endpoint: {vuln.url}",
        "2. Préparez un script pour envoyer des requêtes concurrentes:",
        " - Python avec asyncio",
        " - Turbo Intruder dans Burp",
        "3. Envoyez 10-20 requêtes simultanées",
        "4. Observez les résultats:",
        " - Stock diminué de plus que la quantité demandée ?",
        " - Compte débité plusieurs fois ?",
        "5. Si oui, race condition confirmée"
        ],
        'tools': f"""
# Script Python simple
import asyncio
import aiohttp

async def send(session):
 async with session.post('{vuln.url}', data='{{"quantity":1}}') as resp:
 return await resp.text()

async def main():
 async with aiohttp.ClientSession() as session:
 tasks = [send(session) for _ in range(10)]
 results = await asyncio.gather(*tasks)
 print(results)

asyncio.run(main())
 """
 }
