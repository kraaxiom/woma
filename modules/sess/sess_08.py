# modules/sess/sess_08.py
"""
WSTG-SESS-08: Testing for Session Puzzling
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_08(BaseModule):
    """
    Module de test du session puzzling
    Détecte les confusions entre variables de session
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Session Puzzling"
        self.wstg_id = "WSTG-SESS-08"
        self.description = "Test for session variable confusion vulnerabilities"

        # Variables de session courantes
        self.session_vars = [
        'user',
        'user_id',
        'username',
        'role',
        'authenticated',
        'logged_in',
        'auth',
        'uid',
        'email',
        'session_id',
        'token',
        'cart',
        'lang',
        'theme'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection du session puzzling
        """
        self.logger.info(f" Scan Session Puzzling sur {self.target}")

        try:
            # 1. Obtenir une session
            session_cookie = await self._get_session()
            if not session_cookie:
                self.logger.info(" Impossible d'obtenir une session")
                return self.vulnerabilities

            # 2. Tester la pollution de variables
            await self._test_variable_pollution(session_cookie)

            # 3. Tester les conflits de noms
            await self._test_name_conflicts(session_cookie)

            # 4. Tester l'initialisation
            await self._test_uninitialized_vars(session_cookie)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Manipulation de session
        """
        self.logger.info(f" Exploitation Session Puzzling sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'session_puzzling':
                # Tenter de manipuler la session
                manipulated = await self._attempt_session_manipulation(vuln)

                if manipulated:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _get_session(self) -> Optional[Dict]:
        """
        Obtient une session
        """
        try:
            response, status, headers = await self.http.get(self.target)

            if 'set-cookie' in headers:
                cookie_match = re.search(r'(session[^=]*=[^;]+)', headers['set-cookie'], re.IGNORECASE)
                if cookie_match:
                    name, value = cookie_match.group(1).split('=', 1)
                    return {name: value}

        except Exception as e:
            self.logger.debug(f"Erreur obtention session: {e}")

        return None

    async def _test_variable_pollution(self, session_cookie: Dict):
        """
        Teste la pollution des variables de session
        """
        # Tester différents paramètres
        for var in self.session_vars[:5]:
            test_url = f"{self.target}?{var}=admin"

            response, status, headers = await self.http.get(
            test_url,
            cookies=session_cookie
            )

            # Chercher des signes de changement de rôle
            if 'admin' in response.lower() and 'user' not in response.lower():
                vuln = Vulnerability(
                id=f"{self.wstg_id}-POLL-{len(self.vulnerabilities)+1}",
                name="Session Variable Pollution",
                description=f"Parameter {var} affects session state",
                severity=Severity.MEDIUM,
                cvss=6.0,
                url=test_url,
                category='session_puzzling',
                parameter=var,
                evidence=f"Setting {var}=admin changed response",
                solution="Validate all session variables server-side",
                references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _test_name_conflicts(self, session_cookie: Dict):
        """
        Teste les conflits de noms entre paramètres et variables de session
        """
        test_pairs = [
        ('user', 'admin'),
        ('role', 'administrator'),
        ('auth', '1'),
        ('logged_in', 'true'),
        ('authenticated', 'yes')
        ]

        for param, value in test_pairs:
            # D'abord, définir via paramètre
            test_url = f"{self.target}?{param}={value}"
            response1, status1, _ = await self.http.get(test_url, cookies=session_cookie)

            # Ensuite, accéder sans paramètre
            response2, status2, _ = await self.http.get(self.target, cookies=session_cookie)

            # Comparer
            if len(response1) != len(response2):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-CONFLICT-{len(self.vulnerabilities)+1}",
                name="Session Variable Name Conflict",
                description=f"Parameter '{param}' conflicts with session variable",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=self.target,
                category='session_puzzling',
                parameter=param,
                evidence=f"Parameter affects session state",
                solution="Use distinct names for session variables and parameters",
                references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _test_uninitialized_vars(self, session_cookie: Dict):
        """
        Teste l'accès à des variables non initialisées
        """
        test_url = f"{self.target}?uninit_var=test"

        response, status, headers = await self.http.get(test_url, cookies=session_cookie)

        # Chercher des erreurs
        error_indicators = [
        'undefined index',
        'undefined variable',
        'notice',
        'warning',
        'uninitialized'
        ]

        for indicator in error_indicators:
            if indicator in response.lower():
                vuln = Vulnerability(
                id=f"{self.wstg_id}-UNINIT-{len(self.vulnerabilities)+1}",
                name="Uninitialized Session Variable Access",
                description=f"Access to uninitialized variable causes error",
                severity=Severity.LOW,
                cvss=3.0,
                url=test_url,
                category='session_puzzling',
                evidence=f"Error: {indicator}",
                solution="Initialize all session variables before use",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                break

    async def _attempt_session_manipulation(self, vuln: Vulnerability) -> bool:
        """
        Tente de manipuler la session
        """
        # Simulation
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Connectez-vous normalement",
        "2. Ajoutez des paramètres à l'URL: ?role=admin, ?user=admin, etc.",
        "3. Observez si le comportement change",
        "4. Testez différentes combinaisons",
        "5. Vérifiez si des erreurs apparaissent avec des variables inconnues"
        ],
        'tools': f"""
# Tester pollution
curl "{self.target}?role=admin"
curl "{self.target}?authenticated=true"

# Tester conflits
curl -c cookies.txt {self.target}
curl -b cookies.txt "{self.target}?user=hacker"

# Tester erreurs
curl "{self.target}?uninit=test"
        """
        }
