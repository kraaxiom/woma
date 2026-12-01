# modules/athn/athn_07.py
"""
WSTG-ATHN-07: Testing for Weak Password Policy
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHN_07(BaseModule):
    """
    Module de test de la politique de mots de passe
    Vérifie les exigences de complexité des mots de passe
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Weak Password Policy"
        self.wstg_id = "WSTG-ATHN-07"
        self.description = "Test password policy strength and enforcement"

        # Pages de changement de mot de passe
        self.password_pages = [
        '/register',
        '/signup',
        '/change-password',
        '/reset-password',
        '/forgot-password',
        '/profile/password',
        '/account/password'
        ]

        # Mots de passe faibles à tester
        self.weak_passwords = [
        'password',
        '123456',
        '12345678',
        'qwerty',
        'abc123',
        'monkey',
        'letmein',
        'dragon',
        'baseball',
        'iloveyou',
        'trustno1',
        'sunshine',
        'master',
        'welcome',
        'shadow',
        'ashley',
        'football',
        'jesus',
        'michael',
        'ninja',
        'passw0rd',
        'admin123',
        'root123',
        'password123',
        '12345',
        '54321',
        '111111',
        'aaaaaa'
        ]

        # Tests de complexité
        self.complexity_tests = [
        {
        'name': 'Minimum length',
        'password': 'a' * 3,
        'expected': False
        },
        {
        'name': 'Uppercase letters',
        'password': 'password123!',
        'expected': False
        },
        {
        'name': 'Lowercase letters',
        'password': 'PASSWORD123!',
        'expected': False
        },
        {
        'name': 'Numbers',
        'password': 'Password!',
        'expected': False
        },
        {
        'name': 'Special characters',
        'password': 'Password123',
        'expected': False
        },
        {
        'name': 'All requirements met',
        'password': 'Password123!',
        'expected': True
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la politique de mots de passe
        """
        self.logger.info(f" Scan Password Policy sur {self.target}")

        try:
            # 1. Trouver une page de création/modification de mot de passe
            password_page = await self._find_password_page()
            if not password_page:
                self.logger.info(" Aucune page de changement de mot de passe trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page trouvée: {password_page}")

            # 2. Tester les mots de passe faibles
            await self._test_weak_passwords(password_page)

            # 3. Tester les exigences de complexité
            await self._test_complexity_requirements(password_page)

            # 4. Tester les mots de passe communs
            await self._test_common_passwords(password_page)

            # 5. Vérifier la présence d'une politique écrite
            await self._check_password_policy_documentation()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Force brute de mots de passe faibles
        """
        self.logger.info(f" Exploitation Password Policy sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_password_policy':
                # Tenter de forcer un mot de passe faible
                cracked = await self._attempt_password_crack(vuln)

                if cracked:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_password_page(self) -> Optional[str]:
        """
        Trouve une page de gestion de mot de passe
        """
        for page in self.password_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                if status == 200:
                    # Vérifier la présence de champs de mot de passe
                    if 'password' in response.lower():
                        return test_url

            except Exception as e:
                continue

        return None

    async def _test_weak_passwords(self, password_page: str):
        """
        Teste l'acceptation de mots de passe faibles
        """
        accepted_weak = []

        for weak_password in self.weak_passwords[:10]: # Limiter
            try:
                # Simuler une inscription ou changement de mot de passe
                data = {
                'username': f'test_{len(accepted_weak)}',
                'email': f'test_{len(accepted_weak)}@test.com',
                'password': weak_password,
                'confirm_password': weak_password
                }

                response, status, headers = await asyncio.wait_for(self.http.post(password_page, data=data), timeout=5)

                # Analyser la réponse
                if self._is_password_accepted(response):
                    accepted_weak.append(weak_password)

            except Exception as e:
                continue

        if accepted_weak:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-WEAK-{len(self.vulnerabilities)+1}",
            name="Weak Passwords Accepted",
            description=f"Common weak passwords accepted: {', '.join(accepted_weak[:5])}",
            severity=Severity.HIGH,
            cvss=7.5,
            url=password_page,
            category='weak_password_policy',
            evidence=f"Accepted passwords: {', '.join(accepted_weak)}",
            solution="Implement strong password policy (min length, complexity)",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    def _is_password_accepted(self, response: str) -> bool:
        """
        Détermine si un mot de passe a été accepté
        """
        success_indicators = ['success', 'account created', 'password changed', 'welcome']
        error_indicators = ['weak', 'invalid', 'error', 'must contain', 'at least']

        response_lower = response.lower()

        for indicator in error_indicators:
            if indicator in response_lower:
                return False

        for indicator in success_indicators:
            if indicator in response_lower:
                return True

        return False

    async def _test_complexity_requirements(self, password_page: str):
        """
        Teste les exigences de complexité
        """
        missing_requirements = []

        for test in self.complexity_tests:
            try:
                data = {
                'username': 'test_complexity',
                'email': 'test@test.com',
                'password': test['password'],
                'confirm_password': test['password']
                }

                response, status, headers = await asyncio.wait_for(self.http.post(password_page, data=data), timeout=5)

                accepted = self._is_password_accepted(response)

                if test['expected'] and not accepted:
                    missing_requirements.append(test['name'])
                elif not test['expected'] and accepted:
                    missing_requirements.append(f"Should reject: {test['name']}")

            except Exception as e:
                continue

        if missing_requirements:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-COMPLEX-{len(self.vulnerabilities)+1}",
            name="Insufficient Password Complexity Requirements",
            description=f"Password policy missing: {', '.join(missing_requirements[:3])}",
            severity=Severity.MEDIUM,
            cvss=6.0,
            url=password_page,
            category='weak_password_policy',
            evidence=f"Missing requirements: {', '.join(missing_requirements)}",
            solution="Enforce minimum length, uppercase, lowercase, numbers, and special chars",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_common_passwords(self, password_page: str):
        """
        Teste l'acceptation de mots de passe communs
        """
        # Liste des 10 mots de passe les plus communs
        top_passwords = [
        '123456', 'password', '12345678', 'qwerty', '123456789',
        '12345', '1234', '111111', '1234567', 'dragon'
        ]

        accepted = []

        for password in top_passwords:
            try:
                data = {
                'username': 'test_common',
                'email': 'test@test.com',
                'password': password,
                'confirm_password': password
                }

                response, status, headers = await asyncio.wait_for(self.http.post(password_page, data=data), timeout=5)

                if self._is_password_accepted(response):
                    accepted.append(password)

            except Exception as e:
                continue

        if accepted:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-COMMON-{len(self.vulnerabilities)+1}",
            name="Common Passwords Accepted",
            description=f"Top common passwords accepted: {', '.join(accepted)}",
            severity=Severity.HIGH,
            cvss=7.0,
            url=password_page,
            category='weak_password_policy',
            evidence=f"Accepted common passwords: {', '.join(accepted)}",
            solution="Block common passwords using a password blacklist",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _check_password_policy_documentation(self):
        """
        Vérifie la présence d'une politique de mots de passe documentée
        """
        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # Chercher des mentions de politique de mot de passe
            policy_indicators = [
            'password must be',
            'password policy',
            'password requirements',
            'at least 8 characters',
            'must contain uppercase',
            'must contain lowercase',
            'must contain number',
            'must contain special'
            ]

            response_lower = response.lower()
            found = [ind for ind in policy_indicators if ind in response_lower]

            if not found:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-DOC-{len(self.vulnerabilities)+1}",
                name="Missing Password Policy Documentation",
                description="No clear password policy displayed to users",
                severity=Severity.LOW,
                cvss=2.0,
                url=self.target,
                category='missing_policy_doc',
                evidence="No password requirements found on site",
                solution="Display password requirements clearly",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _attempt_password_crack(self, vuln: Vulnerability) -> bool:
        """
        Tente de forcer un mot de passe faible
        """
        # Simuler une attaque par dictionnaire
        login_url = urllib.parse.urljoin(self.target, '/login')

        for password in self.weak_passwords[:20]:
            try:
                data = {'username': 'admin', 'password': password}
                response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

                if self._is_password_accepted(response):
                    return True

            except Exception as e:
                continue

        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Accédez à la page d'inscription ou de changement de mot de passe",
        "2. Testez des mots de passe faibles:",
        " - 'password'",
        " - '123456'",
        " - 'qwerty'",
        "3. Testez des mots de passe trop courts: 'a'",
        "4. Testez sans chiffres: 'Password'",
        "5. Testez sans majuscules: 'password123'",
        "6. Notez les messages d'erreur"
        ],
        'tools': f"""
# Test inscription avec mot de passe faible
curl -X POST -d "username=test&password=123456&email=test@test.com" {self.target}/register

# Test changement de mot de passe
curl -X POST -d "current=oldpass&new=123456" {self.target}/change-password

# Voir les exigences
curl {self.target}/register | grep -i password
        """
        }
