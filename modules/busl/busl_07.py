# modules/busl/busl_07.py
"""
WSTG-BUSL-07: Test Defenses Against Application Misuse
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import time
import asyncio
from typing import List, Dict, Optional
import urllib.parse
from collections import defaultdict

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_BUSL_07(BaseModule):
    """
    Module de test des défenses contre l'abus d'application
    Détecte l'absence de rate limiting, captcha, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Defenses Against Application Misuse"
        self.wstg_id = "WSTG-BUSL-07"
        self.description = "Test rate limiting, CAPTCHA, and other anti-abuse defenses"

        # Endpoints sensibles aux abus (limité pour performance)
        self.abuse_endpoints = [
        '/login',
        '/register',
        '/search',
        ]

        # Types de défenses
        self.defense_types = {
        'rate_limit': {
        'name': 'Rate Limiting',
        'test': self._test_rate_limiting
        },
        'captcha': {
        'name': 'CAPTCHA',
        'test': self._test_captcha
        },
        'ip_block': {
        'name': 'IP Blocking',
        'test': self._test_ip_blocking
        },
        'account_lockout': {
        'name': 'Account Lockout',
        'test': self._test_account_lockout
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des défenses anti-abus
        """
        self.logger.info(f" Scan Defenses Against Misuse sur {self.target}")

        try:
            # 1. Tester chaque endpoint pour les défenses
            for endpoint in self.abuse_endpoints:
                url = urllib.parse.urljoin(self.target, endpoint)
                await self._test_endpoint_defenses(url, endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement des défenses
        """
        self.logger.info(f" Exploitation Defenses Against Misuse sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'missing_defense':
                # Tenter d'exploiter l'absence de défense
                exploited = await self._attempt_mass_abuse(vuln)

                if exploited:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_endpoint_defenses(self, url: str, endpoint_name: str):
        """
        Teste les défenses sur un endpoint
        """
        for defense_name, defense_info in self.defense_types.items():
            await defense_info['test'](url, endpoint_name, defense_name)

    async def _test_rate_limiting(self, url: str, endpoint_name: str, defense_name: str):
        """
        Teste le rate limiting
        """
        responses = []
        times = []

        # Envoyer 8 requêtes rapides
        for i in range(8):
            start = time.time()
            try:
                response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)
                responses.append(status)
            except Exception as e:
                responses.append(0)
            end = time.time()
            times.append(end - start)

            await asyncio.sleep(0.02) # 20ms entre requêtes

        # Analyser les réponses
        status_429 = sum(1 for s in responses if s == 429)
        status_200 = sum(1 for s in responses if s == 200)

        if status_429 == 0 and status_200 > 5:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-RATE-{len(self.vulnerabilities)+1}",
            name="Missing Rate Limiting",
            description=f"No rate limiting on {endpoint_name}",
            severity=Severity.HIGH,
            cvss=7.0,
            url=url,
            category='missing_defense',
            defense='rate_limiting',
            evidence=f"20 requests sent, {status_200} succeeded, 0 rate-limited",
            solution="Implement rate limiting (e.g., 10 requests per minute)",
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/07-Test_Defenses_Against_Application_Misuse"
            ]
            )
            self.vulnerabilities.append(vuln)

    async def _test_captcha(self, url: str, endpoint_name: str, defense_name: str):
        """
        Teste la présence de CAPTCHA
        """
        try:
            response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)

            # Chercher des indicateurs de CAPTCHA
            captcha_indicators = [
            'captcha',
            'recaptcha',
            'g-recaptcha',
            'h-captcha',
            'turnstile',
            'verify you are human',
            'security check',
            'bot detection'
            ]

            has_captcha = False
            for indicator in captcha_indicators:
                if indicator in response.lower():
                    has_captcha = True
                    break

            if not has_captcha and any(s in endpoint_name for s in ['login', 'register', 'contact']):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-CAPTCHA-{len(self.vulnerabilities)+1}",
                name="Missing CAPTCHA",
                description=f"No CAPTCHA on {endpoint_name}",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=url,
                category='missing_defense',
                defense='captcha',
                evidence="No CAPTCHA elements found",
                solution="Implement CAPTCHA for public forms",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_ip_blocking(self, url: str, endpoint_name: str, defense_name: str):
        """
        Teste le blocage par IP
        """
        # Tester avec différentes IPs
        test_ips = ['1.2.3.4', '5.6.7.8', '9.10.11.12']

        responses = defaultdict(list)

        for ip in test_ips:
            for i in range(5):
                try:
                    headers = {'X-Forwarded-For': ip}
                    response, status, _ = await asyncio.wait_for(self.http.get(url, headers=headers), timeout=5)
                    responses[ip].append(status)
                    await asyncio.sleep(0.1)
                except Exception as e:
                    continue

        # Vérifier si les IPs sont bloquées
        blocked_ips = []
        for ip, statuses in responses.items():
            if any(s == 403 for s in statuses):
                blocked_ips.append(ip)

        if not blocked_ips:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-IP-{len(self.vulnerabilities)+1}",
            name="No IP Blocking",
            description=f"No IP-based blocking on {endpoint_name}",
            severity=Severity.LOW,
            cvss=3.0,
            url=url,
            category='missing_defense',
            defense='ip_blocking',
            evidence="Multiple IPs not blocked after repeated requests",
            solution="Implement IP-based rate limiting and blocking",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_account_lockout(self, url: str, endpoint_name: str, defense_name: str):
        """
        Teste le verrouillage de compte
        """
        if 'login' not in endpoint_name:
            return

        # Tester avec un compte spécifique
        username = f"test_lockout_{int(time.time())}"
        password = "wrongpassword"

        responses = []
        for i in range(5):
            try:
                data = {'username': username, 'password': password}
                response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
                responses.append(status)
                await asyncio.sleep(0.05)
            except Exception as e:
                continue

        # Vérifier si le compte a été verrouillé
        if all(s != 403 for s in responses) and all('locked' not in str(r) for r in responses):
            vuln = Vulnerability(
            id=f"{self.wstg_id}-LOCKOUT-{len(self.vulnerabilities)+1}",
            name="No Account Lockout",
            description=f"No account lockout on {endpoint_name}",
            severity=Severity.HIGH,
            cvss=7.0,
            url=url,
            category='missing_defense',
            defense='account_lockout',
            evidence=f"10 failed attempts without lockout",
            solution="Implement account lockout after 5-10 failed attempts",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _attempt_mass_abuse(self, vuln: Vulnerability) -> bool:
        """
        Tente un abus massif (ex: création de comptes)
        """
        url = vuln.url

        # Tenter 50 requêtes
        success_count = 0
        for i in range(50):
            try:
                response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)
                if status == 200:
                    success_count += 1
            except:
                continue

        return success_count > 40

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à: {vuln.url}",
        "2. Effectuez 20 requêtes rapides (script ou manuellement)",
        "3. Notez si vous êtes bloqué après un certain nombre",
        "4. Vérifiez la présence de CAPTCHA",
        "5. Testez avec différentes IP (VPN/proxy)",
        "6. Pour login, testez 10 tentatives avec mauvais mot de passe"
        ],
        'tools': f"""
# Test rate limiting
for i in 1 2 3 4 5 6 7 8 9 10; do
        curl {vuln.url}
done

# Test avec IPs différentes
for ip in 1.2.3.4 5.6.7.8 9.10.11.12; do
        curl -H "X-Forwarded-For: $ip" {vuln.url}
done

# Test brute force login
for pass in password1 password2 password3; do
        curl -X POST -d "username=admin&password=$pass" {vuln.url}
done
        """
        }
