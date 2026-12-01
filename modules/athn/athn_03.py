# modules/athn/athn_03.py
"""
WSTG-ATHN-03: Testing for Weak Lock Out Mechanism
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

class WSTG_ATHN_03(BaseModule):
    """
    Module de test du mécanisme de verrouillage
    Vérifie la protection contre les attaques par brute-force
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Weak Lock Out Mechanism"
        self.wstg_id = "WSTG-ATHN-03"
        self.description = "Test account lockout mechanism after failed attempts"

        # Pages de login à tester
        self.login_urls = [
        '/login',
        '/signin',
        '/auth/login',
        '/user/login',
        '/admin/login',
        '/wp-login.php'
        ]

        # Nombre de tentatives
        self.test_attempts = 10

        # Temporisations entre tentatives
        self.delays = [0, 0.1, 0.5, 1, 2, 5]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du mécanisme de verrouillage
        """
        self.logger.info(f" Scan Lock Out Mechanism sur {self.target}")

        try:
            # 1. Trouver une page de login
            login_url = await self._find_login_page()
            if not login_url:
                self.logger.info(" Aucune page de login trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page de login: {login_url}")

            # 2. Tester le verrouillage par tentatives
            await self._test_brute_force_protection(login_url)

            # 3. Tester la durée de verrouillage
            await self._test_lockout_duration(login_url)

            # 4. Tester les contournements
            await self._test_lockout_bypass(login_url)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement du verrouillage
        """
        self.logger.info(f" Exploitation Lock Out Mechanism sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'no_lockout':
                # Tenter un brute-force
                brute_success = await self._attempt_bruteforce(vuln)

                if brute_success:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_login_page(self) -> Optional[str]:
        """
        Trouve une page de login
        """
        for path in self.login_urls:
            test_url = urllib.parse.urljoin(self.target, path)

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                if status == 200:
                    # Vérifier la présence d'un formulaire de login
                    indicators = ['password', 'login', 'signin']
                    response_lower = response.lower()

                    if any(ind in response_lower for ind in indicators):
                        return test_url

            except Exception as e:
                continue

        return None

    async def _test_brute_force_protection(self, login_url: str):
        """
        Teste la protection contre le brute-force
        """
        test_username = f"test_user_{int(time.time())}"
        test_password = "wrong_password"

        successful_attempts = 0
        responses = []

        for i in range(self.test_attempts):
            try:
                data = {
                'username': test_username,
                'password': test_password
                }

                response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

                responses.append({
                'attempt': i + 1,
                'status': status,
                'response_length': len(response)
                })

                # Vérifier si on est bloqué
                if status in [403, 429] or 'locked' in response.lower():
                    break

                successful_attempts += 1

                # Petite pause pour éviter de surcharger
                await asyncio.sleep(0.1)

            except Exception as e:
                continue

        if successful_attempts == self.test_attempts:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-LOCK-{len(self.vulnerabilities)+1}",
            name="No Account Lockout Mechanism",
            description=f"Account not locked after {self.test_attempts} failed attempts",
            severity=Severity.HIGH,
            cvss=7.5,
            url=login_url,
            category='no_lockout',
            evidence=f"Successfully made {successful_attempts} failed attempts",
            solution="Implement account lockout after 5-10 failed attempts",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_lockout_duration(self, login_url: str):
        """
        Teste la durée de verrouillage
        """
        # D'abord, provoquer un verrouillage
        test_username = f"lockout_test_{int(time.time())}"
        test_password = "wrong_password"

        # Tentatives pour verrouiller
        for i in range(10):
            try:
                data = {'username': test_username, 'password': test_password}
                await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)
            except:
                pass

        await asyncio.sleep(0.1)

        # Tester après différents délais
        for delay in self.delays:
            await asyncio.sleep(delay)

            try:
                data = {'username': test_username, 'password': test_password}
                response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

                if status not in [403, 429] and 'locked' not in response.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-DUR-{len(self.vulnerabilities)+1}",
                    name="Short Lockout Duration",
                    description=f"Account unlocked after only {delay} seconds",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=login_url,
                    category='short_lockout',
                    evidence=f"Account usable after {delay}s",
                    solution="Implement lockout of at least 15-30 minutes",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _test_lockout_bypass(self, login_url: str):
        """
        Teste les contournements du verrouillage
        """
        test_username = f"bypass_test_{int(time.time())}"
        test_password = "wrong_password"

        # Provoquer un verrouillage
        for i in range(10):
            try:
                data = {'username': test_username, 'password': test_password}
                await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)
            except:
                pass

        await asyncio.sleep(0.1)

        # Tester différents contournements
        bypass_tests = [
        {'X-Forwarded-For': '1.2.3.4'}, # Changer IP
        {'User-Agent': 'Different Browser'}, # Changer User-Agent
        {'Cookie': 'new_session=12345'}, # Nouvelle session
        ]

        for headers in bypass_tests:
            try:
                data = {'username': test_username, 'password': test_password}
                response, status, headers_resp = await asyncio.wait_for(self.http.post(
                login_url,
                data=data,
                headers=headers
                ), timeout=5)

                if status not in [403, 429] and 'locked' not in response.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-BYPASS-{len(self.vulnerabilities)+1}",
                    name="Lockout Mechanism Bypass",
                    description=f"Lockout bypassed by changing {list(headers.keys())[0]}",
                    severity=Severity.HIGH,
                    cvss=7.5,
                    url=login_url,
                    category='lockout_bypass',
                    evidence=f"Bypassed with {headers}",
                    solution="Lock based on username, not IP/session",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _attempt_bruteforce(self, vuln: Vulnerability) -> bool:
        """
        Tente un brute-force basique
        """
        login_url = vuln.url
        common_passwords = ['password', '123456', 'admin', 'test', 'welcome']

        for password in common_passwords:
            try:
                data = {'username': 'admin', 'password': password}
                response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

                if self._is_login_successful(response, status):
                    return True

                await asyncio.sleep(0.1)

            except Exception as e:
                continue

        return False

    def _is_login_successful(self, response: str, status: int) -> bool:
        """
        Détermine si une tentative de login a réussi
        """
        if status in [301, 302, 303, 307, 308]:
            return True

        success_indicators = ['dashboard', 'welcome', 'logged in', 'success']
        failure_indicators = ['invalid', 'incorrect', 'error']

        response_lower = response.lower()

        for indicator in failure_indicators:
            if indicator in response_lower:
                return False

        for indicator in success_indicators:
            if indicator in response_lower:
                return True

        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à: {vuln.url}",
        "2. Essayez de vous connecter avec un mauvais mot de passe 10 fois",
        "3. Notez si le compte est verrouillé",
        "4. Attendez 5 minutes et réessayez",
        "5. Essayez avec une IP différente (VPN/proxy)",
        "6. Vérifiez si le verrouillage est contournable"
        ],
        'tools': f"""
# Test brute-force basique
for i in {{1..20}}; do
        curl -X POST -d "username=admin&password=wrong$i" {vuln.url}
done

# Test avec délai
for i in {{1..20}}; do
        curl -X POST -d "username=admin&password=wrong" {vuln.url}
        sleep 0.5
done

# Test avec IP différente
curl -H "X-Forwarded-For: 1.2.3.$i" -X POST -d "username=admin&password=wrong" {vuln.url}
        """
        }
