# modules/sess/sess_03.py
"""
WSTG-SESS-03: Testing for Session Fixation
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

class WSTG_SESS_03(BaseModule):
    """
    Module de test de fixation de session
    Détecte si l'application accepte des IDs de session prédéfinis
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Session Fixation"
        self.wstg_id = "WSTG-SESS-03"
        self.description = "Test for session fixation vulnerabilities"

        # Pages de login
        self.login_pages = [
        '/login',
        '/signin',
        '/auth/login',
        '/user/login',
        '/account/login'
        ]

        # IDs de session de test
        self.test_session_id = f"WOMA_SESSION_FIXATION_{int(time.time())}"

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de fixation de session
        """
        self.logger.info(f" Scan Session Fixation sur {self.target}")

        try:
            # 1. Trouver une page de login
            login_url = await self._find_login_page()
            if not login_url:
                self.logger.info(" Aucune page de login trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page de login: {login_url}")

            # 2. Tester la fixation de session
            await self._test_session_fixation(login_url)

            # 3. Tester via paramètre URL
            await self._test_url_session_fixation(login_url)

            # 4. Tester la régénération après login
            await self._test_session_regeneration(login_url)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Fixation de session
        """
        self.logger.info(f" Exploitation Session Fixation sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'session_fixation':
                # Tenter de fixer une session
                fixed = await self._attempt_session_fixation(vuln)

                if fixed:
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
        for page in self.login_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    # Vérifier la présence d'un formulaire
                    if 'password' in response.lower() and ('login' in response.lower() or 'signin' in response.lower()):
                        return test_url

            except Exception as e:
                continue

        return None

    async def _test_session_fixation(self, login_url: str):
        """
        Teste la fixation de session
        """
        # Étape 1: Obtenir un cookie avec un ID prédéfini
        custom_cookies = {'sessionid': self.test_session_id}

        response, status, headers = await self.http.get(
        login_url,
        cookies=custom_cookies
        )

        # Étape 2: Vérifier si le cookie a été accepté
        if 'set-cookie' in headers:
            set_cookie = headers['set-cookie']

            # Vérifier si notre ID est toujours là
            if self.test_session_id in set_cookie:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-FIX-{len(self.vulnerabilities)+1}",
                name="Session Fixation Vulnerability",
                description="Application accepts pre-defined session IDs",
                severity=Severity.CRITICAL,
                cvss=9.0,
                url=login_url,
                category='session_fixation',
                evidence=f"Session ID {self.test_session_id} was accepted",
                solution="Generate new session ID after login and don't accept user-provided IDs",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                return

        # Étape 3: Tenter une connexion avec l'ID fixé
        data = {'username': 'test', 'password': 'test'}

        response, status, headers = await self.http.post(
        login_url,
        data=data,
        cookies=custom_cookies
        )

        # Étape 4: Vérifier si l'ID est toujours le même
        if 'set-cookie' in headers:
            set_cookie = headers['set-cookie']

            if self.test_session_id in set_cookie:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-FIX-{len(self.vulnerabilities)+1}",
                name="Session Fixation After Login",
                description="Session ID not regenerated after login",
                severity=Severity.CRITICAL,
                cvss=9.5,
                url=login_url,
                category='session_fixation',
                evidence=f"Session ID {self.test_session_id} persisted after login",
                solution="Regenerate session ID after successful authentication",
                references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _test_url_session_fixation(self, login_url: str):
        """
        Teste la fixation via paramètre URL
        """
        # Construire URL avec session dans les paramètres
        test_url = f"{login_url}?sessionid={self.test_session_id}&PHPSESSID={self.test_session_id}&jsessionid={self.test_session_id}"

        response, status, headers = await self.http.get(test_url)

        # Vérifier si le cookie a été créé avec notre ID
        if 'set-cookie' in headers:
            set_cookie = headers['set-cookie']

            for session_param in ['sessionid', 'phpsessid', 'jsessionid']:
                if session_param in set_cookie.lower() and self.test_session_id in set_cookie:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-URL-{len(self.vulnerabilities)+1}",
                    name="URL-Based Session Fixation",
                    description=f"Session ID accepted via URL parameter {session_param}",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=login_url,
                    category='session_fixation',
                    evidence=f"Session ID from URL parameter was accepted",
                    solution="Do not accept session IDs from URL parameters",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

    async def _test_session_regeneration(self, login_url: str):
        """
        Teste la régénération de session après login
        """
        # Obtenir un ID avant login
        response, status, headers = await self.http.get(login_url)

        pre_login_cookie = None
        if 'set-cookie' in headers:
            match = re.search(r'session(?:id)?=([^;]+)', headers['set-cookie'], re.IGNORECASE)
            if match:
                pre_login_cookie = match.group(1)

        if not pre_login_cookie:
            return

        # Simuler un login
        data = {'username': 'test', 'password': 'test'}
        response, status, headers = await self.http.post(login_url, data=data)

        post_login_cookie = None
        if 'set-cookie' in headers:
            match = re.search(r'session(?:id)?=([^;]+)', headers['set-cookie'], re.IGNORECASE)
            if match:
                post_login_cookie = match.group(1)

        # Comparer
        if post_login_cookie and post_login_cookie == pre_login_cookie:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-REGEN-{len(self.vulnerabilities)+1}",
            name="Session ID Not Regenerated After Login",
            description="Session ID remains the same after authentication",
            severity=Severity.CRITICAL,
            cvss=9.5,
            url=login_url,
            category='session_fixation',
            evidence=f"Pre-login: {pre_login_cookie}, Post-login: {post_login_cookie}",
            solution="Always regenerate session ID after successful login",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _attempt_session_fixation(self, vuln: Vulnerability) -> bool:
        """
        Tente une fixation de session
        """
        # Simulation - retourne toujours False
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Obtenez un ID de session (ex: en visitant le site)",
        "2. Notez cet ID",
        "3. Connectez-vous avec cet ID (via cookie ou URL)",
        "4. Vérifiez si l'ID a changé après connexion",
        "5. Si l'ID est le même, la session est fixable"
        ],
        'tools': f"""
# Fixer un ID via cookie
curl -b "sessionid=WOMA_TEST_123" {self.target}/
curl -b "sessionid=WOMA_TEST_123" {self.target}/login -X POST -d "username=test&password=test"

# Fixer via URL
curl "{self.target}/login?PHPSESSID=WOMA_TEST_123"

# Vérifier l'ID
curl -I {self.target} | grep -i set-cookie
        """
        }
