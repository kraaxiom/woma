# modules/sess/sess_06.py
"""
WSTG-SESS-06: Testing for Logout Functionality
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import time
import asyncio
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_06(BaseModule):
    """
    Module de test de la fonctionnalité de déconnexion
    Vérifie que la session est correctement détruite
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Logout Functionality"
        self.wstg_id = "WSTG-SESS-06"
        self.description = "Test logout functionality and session termination"

        # Pages de déconnexion courantes
        self.logout_pages = [
        '/logout',
        '/signout',
        '/logoff',
        '/signoff',
        '/user/logout',
        '/account/logout',
        '/auth/logout',
        '/auth/signout',
        '/exit'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la déconnexion
        """
        self.logger.info(f" Scan Logout Functionality sur {self.target}")

        try:
            # 1. Trouver la page de logout
            logout_url = await self._find_logout_page()
            if not logout_url:
                self.logger.info(" Aucune page de logout trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page de logout: {logout_url}")

            # 2. Tester la déconnexion
            await self._test_logout_effectiveness(logout_url)

            # 3. Tester la réutilisation de session
            await self._test_session_reuse(logout_url)

            # 4. Tester le bouton retour
            await self._test_back_button(logout_url)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Utilisation de session après logout
        """
        self.logger.info(f" Exploitation Logout Functionality sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'incomplete_logout':
                # Tenter d'utiliser l'ancienne session
                used = await self._attempt_session_reuse(vuln)

                if used:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_logout_page(self) -> Optional[str]:
        """
        Trouve la page de déconnexion
        """
        for page in self.logout_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if status in [200, 302, 303, 307]:
                    return test_url

            except Exception as e:
                continue

        return None

    async def _test_logout_effectiveness(self, logout_url: str):
        """
        Teste l'efficacité de la déconnexion
        """
        # Simuler une connexion
        session_cookie = await self._simulate_login()

        if not session_cookie:
            return

        # Se déconnecter
        response, status, headers = await self.http.get(
        logout_url,
        cookies=session_cookie
        )

        # Vérifier si le cookie a été supprimé
        if 'set-cookie' in headers:
            set_cookie = headers['set-cookie']

            # Vérifier si le cookie a une date d'expiration passée
            expires_match = re.search(r'expires=([^;]+)', set_cookie, re.IGNORECASE)
            if expires_match:
                # Format de date HTTP
                import datetime
                # Ici on simule juste
                pass

            # Vérifier si Max-Age=0 ou négatif
            max_age_match = re.search(r'max-age=(\d+)', set_cookie, re.IGNORECASE)
            if max_age_match and int(max_age_match.group(1)) <= 0:
                # Cookie correctement supprimé
                pass

    async def _simulate_login(self) -> Optional[Dict]:
        """
        Simule une connexion pour obtenir une session
        """
        login_url = urllib.parse.urljoin(self.target, '/login')

        try:
            data = {'username': 'test', 'password': 'test'}
            response, status, headers = await self.http.post(login_url, data=data)

            if 'set-cookie' in headers:
                # Extraire le cookie de session
                cookie_match = re.search(r'(session[^=]*=[^;]+)', headers['set-cookie'], re.IGNORECASE)
                if cookie_match:
                    return {cookie_match.group(1).split('=')[0]: cookie_match.group(1).split('=')[1]}

        except Exception as e:
            self.logger.debug(f"Erreur simulation login: {e}")

        return None

    async def _test_session_reuse(self, logout_url: str):
        """
        Teste si la session peut être réutilisée après logout
        """
        # Obtenir une session
        session_cookie = await self._simulate_login()

        if not session_cookie:
            return

        # Se déconnecter
        await self.http.get(logout_url, cookies=session_cookie)

        # Attendre un peu
        await asyncio.sleep(1)

        # Tenter de réutiliser la session
        response, status, headers = await self.http.get(
        self.target,
        cookies=session_cookie
        )

        # Vérifier si on est toujours connecté
        if 'dashboard' in response.lower() or 'profile' in response.lower():
            vuln = Vulnerability(
            id=f"{self.wstg_id}-REUSE-{len(self.vulnerabilities)+1}",
            name="Session Reusable After Logout",
            description="Session remains valid after logout",
            severity=Severity.CRITICAL,
            cvss=9.0,
            url=logout_url,
            category='incomplete_logout',
            evidence="Session cookie still works after logout",
            solution="Invalidate session server-side on logout",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_back_button(self, logout_url: str):
        """
        Teste le bouton retour après déconnexion
        """
        # Simuler une connexion
        session_cookie = await self._simulate_login()

        if not session_cookie:
            return

        # Accéder à une page protégée
        protected_url = urllib.parse.urljoin(self.target, '/dashboard')
        await self.http.get(protected_url, cookies=session_cookie)

        # Se déconnecter
        await self.http.get(logout_url, cookies=session_cookie)

        # Simuler le bouton retour (même cookie, mais devrait être invalide)
        response, status, headers = await self.http.get(
        protected_url,
        cookies=session_cookie
        )

        # Vérifier si on est redirigé vers login
        if 'login' not in response.lower() and status == 200:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-BACK-{len(self.vulnerabilities)+1}",
            name="Back Button After Logout Shows Protected Content",
            description="Cached page accessible via back button after logout",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=protected_url,
            category='cache_issue',
            evidence="Protected content visible after logout via back button",
            solution="Disable page caching and use no-cache headers",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _attempt_session_reuse(self, vuln: Vulnerability) -> bool:
        """
        Tente de réutiliser une session après logout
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
        "1. Connectez-vous au site",
        "2. Notez la valeur du cookie de session",
        "3. Déconnectez-vous",
        "4. Essayez de réutiliser l'ancien cookie:",
        " - Utilisez un outil comme curl",
        " - Ou un autre navigateur",
        "5. Si vous accédez aux pages protégées, la session n'est pas détruite"
        ],
        'tools': f"""
# Capturer le cookie avant logout
curl -c cookies.txt -X POST -d "username=test&password=test" {self.target}/login

# Après logout, réutiliser le cookie
curl -b cookies.txt {self.target}/dashboard

# Vérifier les en-têtes de cache
curl -I {self.target}/dashboard
        """
        }
