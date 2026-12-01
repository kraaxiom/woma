# modules/idnt/idnt_04.py
"""
WSTG-IDNT-04: Testing for Account Enumeration and Guessable User Account
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import time
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_IDNT_04(BaseModule):
    """
    Module de test d'énumération de comptes
    Détecte si les noms d'utilisateur peuvent être découverts
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Account Enumeration"
        self.wstg_id = "WSTG-IDNT-04"
        self.description = "Test for user account enumeration vulnerabilities"

        self.enumeration_pages = [
            '/login',
            '/signin',
            '/signin/login',
            '/auth/login',
            '/user/login',
            '/account/login',
            '/forgot-password',
            '/reset-password',
            '/register',
            '/signup',
            '/lost-password',
            '/password-recovery'
        ]

        self.common_usernames = [
            'admin', 'administrator', 'root', 'user', 'test',
            'guest', 'demo', 'webmaster', 'info', 'contact',
            'support', 'help', 'sales', 'marketing', 'billing',
            'john', 'jane', 'james', 'mary', 'david', 'sarah'
        ]

        self.test_passwords = [
            'password', '123456', 'admin', 'test', 'password123',
            'welcome', 'login', 'pass@123', 'P@ssw0rd', 'changeme'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test d'énumération de comptes
        """
        self.logger.info(f" Scan Account Enumeration sur {self.target}")

        try:
            auth_pages = await self._find_auth_pages()
            self.logger.info(f" {len(auth_pages)} pages d'auth trouvées")

            for auth_url in auth_pages:
                await self._test_error_messages(auth_url)
                await self._test_response_timing(auth_url)
                await self._test_password_recovery(auth_url)
                await self._test_registration_enumeration(auth_url)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Énumération massive de comptes
        """
        self.logger.info(f" Exploitation Account Enumeration sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'account_enumeration':
                enumerated = await self._attempt_bulk_enumeration(vuln)

                if enumerated:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.enumerated_users = enumerated[:10]
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_auth_pages(self) -> List[str]:
        """
        Trouve les pages d'authentification
        """
        found = []

        for page in self.enumeration_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    found.append(test_url)

            except Exception as e:
                continue

        return found

    async def _test_error_messages(self, auth_url: str):
        """
        Teste les messages d'erreur pour l'énumération
        """
        unknown_user = f"unknown_{int(time.time())}"
        unknown_data = {
            'username': unknown_user,
            'password': 'randompass123',
            'email': f"{unknown_user}@test.com"
        }

        for known_user in self.common_usernames[:5]:
            known_data = {
                'username': known_user,
                'password': 'randompass123',
                'email': f"{known_user}@test.com"
            }

            try:
                unknown_response, unknown_status, _ = await self.http.post(
                    auth_url,
                    data=unknown_data
                )

                known_response, known_status, _ = await self.http.post(
                    auth_url,
                    data=known_data
                )

                if unknown_response != known_response:
                    diff_analysis = self._analyze_response_differences(
                        unknown_response, known_response
                    )

                    if diff_analysis['enumeration_possible']:
                        vuln = Vulnerability(
                            id=f"{self.wstg_id}-ERR-{len(self.vulnerabilities)+1}",
                            name="Account Enumeration via Error Messages",
                            description="Different error messages for existing/non-existing users",
                            severity=Severity.MEDIUM,
                            cvss=5.0,
                            url=auth_url,
                            category='account_enumeration',
                            evidence=diff_analysis['evidence'],
                            solution="Use generic error messages for all failed logins",
                            references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

            except Exception as e:
                continue

    def _analyze_response_differences(self, unknown: str, known: str) -> Dict:
        """
        Analyse les différences entre deux réponses
        """
        result = {
            'enumeration_possible': False,
            'evidence': ''
        }

        diff_patterns = [
            ('invalid username', 'invalid password'),
            ('user not found', 'password incorrect'),
            ("doesn't exist", "incorrect"),
            ('no account', 'wrong password'),
            ('unknown user', 'invalid credentials')
        ]

        unknown_lower = unknown.lower()
        known_lower = known.lower()

        for pattern1, pattern2 in diff_patterns:
            if pattern1 in unknown_lower and pattern2 in known_lower:
                result['enumeration_possible'] = True
                result['evidence'] = f"Unknown: '{pattern1}' - Known: '{pattern2}'"
                break
            elif pattern2 in unknown_lower and pattern1 in known_lower:
                result['enumeration_possible'] = True
                result['evidence'] = f"Unknown: '{pattern2}' - Known: '{pattern1}'"
                break

        return result

    async def _test_response_timing(self, auth_url: str):
        """
        Teste les différences de timing dans les réponses
        """
        unknown_user = f"unknown_{int(time.time())}"
        timings = []

        for known_user in self.common_usernames[:3]:
            start = time.time()
            data = {'username': unknown_user, 'password': 'test'}
            await self.http.post(auth_url, data=data)
            unknown_time = time.time() - start

            start = time.time()
            data = {'username': known_user, 'password': 'test'}
            await self.http.post(auth_url, data=data)
            known_time = time.time() - start

            timings.append({
                'known': known_time,
                'unknown': unknown_time,
                'diff': abs(known_time - unknown_time)
            })

        avg_diff = sum(t['diff'] for t in timings) / len(timings)

        if avg_diff > 0.5:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-TIME-{len(self.vulnerabilities)+1}",
                name="Account Enumeration via Timing Attack",
                description="Response times differ between existing and non-existing users",
                severity=Severity.MEDIUM,
                cvss=5.5,
                url=auth_url,
                category='account_enumeration',
                evidence=f"Average timing difference: {avg_diff:.3f}s",
                solution="Implement constant-time comparison for authentication",
                references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_password_recovery(self, auth_url: str):
        """
        Teste l'énumération via la récupération de mot de passe
        """
        recovery_url = auth_url.replace('login', 'forgot-password')
        if recovery_url == auth_url:
            recovery_url = auth_url.replace('signin', 'forgot-password')

        try:
            response, status, headers = await self.http.get(recovery_url)

            if status == 200:
                unknown_user = f"unknown_{int(time.time())}"
                unknown_data = {'email': f"{unknown_user}@test.com", 'username': unknown_user}

                for known_user in self.common_usernames[:3]:
                    known_data = {'email': f"{known_user}@test.com", 'username': known_user}

                    unknown_response, _, _ = await self.http.post(
                        recovery_url,
                        data=unknown_data
                    )
                    known_response, _, _ = await self.http.post(
                        recovery_url,
                        data=known_data
                    )

                    if unknown_response != known_response:
                        vuln = Vulnerability(
                            id=f"{self.wstg_id}-RECOVERY-{len(self.vulnerabilities)+1}",
                            name="Account Enumeration via Password Recovery",
                            description="Password recovery reveals if account exists",
                            severity=Severity.HIGH,
                            cvss=6.5,
                            url=recovery_url,
                            category='account_enumeration',
                            evidence="Different responses for existing/non-existing accounts",
                            solution="Use generic messages in password recovery",
                            references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        except Exception as e:
            pass

    async def _test_registration_enumeration(self, auth_url: str):
        """
        Teste l'énumération via l'inscription
        """
        register_url = auth_url.replace('login', 'register')
        if register_url == auth_url:
            register_url = auth_url.replace('signin', 'register')

        try:
            response, status, headers = await self.http.get(register_url)

            if status == 200:
                for known_user in self.common_usernames[:5]:
                    data = {
                        'username': known_user,
                        'email': f"{known_user}@test.com",
                        'password': 'Test123!@#'
                    }

                    reg_response, reg_status, _ = await self.http.post(
                        register_url,
                        data=data
                    )

                    exists_indicators = [
                        'already exists',
                        'already taken',
                        'already in use',
                        'username exists',
                        'email exists',
                        'duplicate'
                    ]

                    response_lower = reg_response.lower()
                    for indicator in exists_indicators:
                        if indicator in response_lower:
                            vuln = Vulnerability(
                                id=f"{self.wstg_id}-REG-{len(self.vulnerabilities)+1}",
                                name="Account Enumeration via Registration",
                                description="Registration reveals if username/email already exists",
                                severity=Severity.MEDIUM,
                                cvss=5.0,
                                url=register_url,
                                category='account_enumeration',
                                evidence=f"Message: '{indicator}' for user '{known_user}'",
                                solution="Use generic messages for existing accounts",
                                references=[]
                            )
                            self.vulnerabilities.append(vuln)
                            break

        except Exception as e:
            pass

    async def _attempt_bulk_enumeration(self, vuln: Vulnerability) -> List[str]:
        """
        Tente d'énumérer plusieurs comptes
        """
        enumerated = []
        auth_url = vuln.url

        for username in self.common_usernames:
            try:
                data = {'username': username, 'password': 'test'}
                response, status, headers = await self.http.post(auth_url, data=data)

                exists_indicators = [
                    'incorrect password',
                    'wrong password',
                    'invalid password',
                    'password incorrect'
                ]

                response_lower = response.lower()
                for indicator in exists_indicators:
                    if indicator in response_lower:
                        enumerated.append(username)
                        break

            except Exception as e:
                continue

        return enumerated

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                f"1. Accédez à la page: {self.target}/login",
                "2. Testez avec un utilisateur inexistant:",
                " Username: unknown_user_123",
                " Password: test",
                "3. Notez le message d'erreur",
                "4. Testez avec un utilisateur commun: admin",
                "5. Comparez les messages",
                "6. Si différents, l'énumération est possible",
                "7. Testez aussi la récupération de mot de passe"
            ],
            'tools': f"""
# Test messages d'erreur
curl -X POST -d "username=unknown&password=test" {self.target}/login
curl -X POST -d "username=admin&password=test" {self.target}/login

# Test timing
time curl -X POST -d "username=unknown&password=test" {self.target}/login
time curl -X POST -d "username=admin&password=test" {self.target}/login

# Test récupération de mot de passe
curl -X POST -d "email=unknown@test.com" {self.target}/forgot-password
curl -X POST -d "email=admin@test.com" {self.target}/forgot-password

# Test inscription
curl -X POST -d "username=admin&email=admin@test.com&password=test" {self.target}/register
        """
        }
