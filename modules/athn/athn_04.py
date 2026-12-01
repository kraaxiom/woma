# modules/athn/athn_04.py
"""
WSTG-ATHN-04: Testing for Bypassing Authentication Schema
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

class WSTG_ATHN_04(BaseModule):
    """
    Module de test des contournements d'authentification
    Détecte les failles permettant d'accéder sans authentification
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Bypassing Authentication Schema"
        self.wstg_id = "WSTG-ATHN-04"
        self.description = "Test for authentication bypass vulnerabilities"

        # Pages protégées à tester
        self.protected_pages = [
        '/admin',
        '/admin/dashboard',
        '/admin/users',
        '/admin/settings',
        '/dashboard',
        '/profile',
        '/account',
        '/settings',
        '/user/profile',
        '/user/settings',
        '/members',
        '/private',
        '/secure',
        '/internal'
        ]

        # Paramètres d'authentification
        self.auth_params = [
        'authenticated', 'auth', 'loggedin', 'logged_in',
        'login', 'admin', 'role', 'user', 'access',
        'token', 'session', 'sid', 'cookie'
        ]

        # Valeurs d'authentification
        self.auth_values = [
        'true', '1', 'yes', 'on', 'enabled',
        'admin', 'administrator', 'root', 'superuser'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des contournements d'authentification
        """
        self.logger.info(f" Scan Authentication Bypass sur {self.target}")

        try:
            # 1. Tester l'accès direct aux pages protégées
            await self._test_direct_access()

            # 2. Tester les paramètres d'URL
            await self._test_url_parameters()

            # 3. Tester les en-têtes
            await self._test_headers()

            # 4. Tester les cookies
            await self._test_cookies()

            # 5. Tester les méthodes HTTP alternatives
            await self._test_http_methods()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Accès sans authentification
        """
        self.logger.info(f" Exploitation Authentication Bypass sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'bypass_possible':
                # Tenter d'accéder sans authentification
                accessed = await self._attempt_bypass(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_direct_access(self):
        """
        Teste l'accès direct aux pages protégées
        """
        for page in self.protected_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                # Vérifier si la page est accessible sans auth
                if await self.looks_found(test_url, status, response):
                    # Vérifier si c'est vraiment une page protégée
                    if self._is_protected_page(response):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-DIRECT-{len(self.vulnerabilities)+1}",
                        name="Direct Page Access Without Authentication",
                        description=f"Protected page {page} accessible without login",
                        severity=Severity.CRITICAL,
                        cvss=9.0,
                        url=test_url,
                        category='bypass_possible',
                        evidence=f"Page {page} returns status {status} without auth",
                        solution="Implement proper authentication checks",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    def _is_protected_page(self, content: str) -> bool:
        """
        Détermine si une page semble protégée
        """
        # Si la page contient des données sensibles, c'est probablement une
        # page protégée — mots isolés ('profile','settings','users','roles')
        # trop génériques, retirés (faux positifs sur pages publiques banales).
        sensitive_indicators = [
        'admin panel', 'user management', 'account information',
        'manage users', 'access permissions', 'admin dashboard',
        ]

        content_lower = content.lower()
        for indicator in sensitive_indicators:
            if indicator in content_lower:
                return True

        return False

    async def _test_url_parameters(self):
        """
        Teste les paramètres d'URL pour contourner l'auth
        """
        for page in self.protected_pages[:5]:
            for param in self.auth_params:
                for value in self.auth_values:
                    test_url = f"{urllib.parse.urljoin(self.target, page)}?{param}={value}"

                    try:
                        response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                        if status == 200 and self._is_protected_page(response):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-URL-{len(self.vulnerabilities)+1}",
                            name="Authentication Bypass via URL Parameter",
                            description=f"Access granted with parameter {param}={value}",
                            severity=Severity.CRITICAL,
                            cvss=9.0,
                            url=test_url,
                            category='bypass_possible',
                            evidence=f"Page accessible with {param}={value}",
                            solution="Do not rely on URL parameters for authentication",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    async def _test_headers(self):
        """
        Teste les en-têtes pour contourner l'auth
        """
        for page in self.protected_pages[:5]:
            for param in self.auth_params:
                for value in self.auth_values:
                    headers = {f'X-{param.capitalize()}': value}

                    try:
                        response, status, headers_resp = await asyncio.wait_for(self.http.get(
                        urllib.parse.urljoin(self.target, page),
                        headers=headers
                        ), timeout=5)

                        if status == 200 and self._is_protected_page(response):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-HEADER-{len(self.vulnerabilities)+1}",
                            name="Authentication Bypass via HTTP Header",
                            description=f"Access granted with header X-{param.capitalize()}: {value}",
                            severity=Severity.CRITICAL,
                            cvss=9.0,
                            url=urllib.parse.urljoin(self.target, page),
                            category='bypass_possible',
                            evidence=f"Header X-{param.capitalize()}: {value} worked",
                            solution="Do not trust headers for authentication",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    async def _test_cookies(self):
        """
        Teste les cookies pour contourner l'auth
        """
        for page in self.protected_pages[:5]:
            for param in self.auth_params:
                for value in self.auth_values:
                    cookies = {param: value}

                    try:
                        response, status, headers_resp = await asyncio.wait_for(self.http.get(
                        urllib.parse.urljoin(self.target, page),
                        cookies=cookies
                        ), timeout=5)

                        if status == 200 and self._is_protected_page(response):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-COOKIE-{len(self.vulnerabilities)+1}",
                            name="Authentication Bypass via Cookie",
                            description=f"Access granted with cookie {param}={value}",
                            severity=Severity.CRITICAL,
                            cvss=9.0,
                            url=urllib.parse.urljoin(self.target, page),
                            category='bypass_possible',
                            evidence=f"Cookie {param}={value} worked",
                            solution="Use secure session management, not simple cookies",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    async def _test_http_methods(self):
        """
        Teste différentes méthodes HTTP pour contourner l'auth
        """
        methods = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE']

        for page in self.protected_pages[:3]:
            for method in methods:
                try:
                    response, status, headers = await asyncio.wait_for(self.http.request(
                    method,
                    urllib.parse.urljoin(self.target, page)
                    ), timeout=5)

                    if status == 200 and self._is_protected_page(response):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-METHOD-{len(self.vulnerabilities)+1}",
                        name="Authentication Bypass via HTTP Method",
                        description=f"Access granted with {method} method",
                        severity=Severity.HIGH,
                        cvss=7.5,
                        url=urllib.parse.urljoin(self.target, page),
                        category='bypass_possible',
                        evidence=f"Page accessible with {method} method",
                        solution="Authenticate all HTTP methods equally",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

                except Exception as e:
                    continue

    async def _attempt_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente d'accéder sans authentification
        """
        try:
            response, status, headers = await asyncio.wait_for(self.http.get(vuln.url), timeout=5)
            return status == 200 and self._is_protected_page(response)
        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Essayez d'accéder directement aux URLs protégées:",
        f" {self.target}/admin",
        f" {self.target}/dashboard",
        "2. Ajoutez des paramètres: ?admin=true, ?authenticated=1",
        "3. Ajoutez des en-têtes: X-Admin: true",
        "4. Changez la méthode HTTP (POST au lieu de GET)",
        "5. Testez différents chemins: /admin/..;/admin"
        ],
        'tools': f"""
# Test accès direct
curl -I {self.target}/admin
curl -I {self.target}/dashboard

# Test paramètres URL
curl -I '{self.target}/admin?admin=true'
curl -I '{self.target}/dashboard?authenticated=1'

# Test en-têtes
curl -H "X-Admin: true" -I {self.target}/admin
curl -H "X-Role: administrator" -I {self.target}/dashboard

# Test cookies
curl -b "admin=true" {self.target}/admin
curl -b "role=administrator" {self.target}/dashboard

# Test méthodes alternatives
curl -X POST {self.target}/admin
curl -X PUT {self.target}/admin
        """
        }
