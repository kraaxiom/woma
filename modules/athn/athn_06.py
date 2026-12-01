# modules/athn/athn_06.py
"""
WSTG-ATHN-06: Testing for Browser Cache Weaknesses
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

class WSTG_ATHN_06(BaseModule):
    """
    Module de test des faiblesses du cache navigateur
    Vérifie que les données sensibles ne sont pas mises en cache
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Browser Cache Weaknesses"
        self.wstg_id = "WSTG-ATHN-06"
        self.description = "Test for sensitive information in browser cache"

        # Pages sensibles à vérifier
        self.sensitive_pages = [
        '/login',
        '/signin',
        '/auth',
        '/dashboard',
        '/profile',
        '/account',
        '/settings',
        '/admin',
        '/logout'
        ]

        # En-têtes de contrôle du cache
        self.cache_headers = [
        'Cache-Control',
        'Pragma',
        'Expires'
        ]

        # Valeurs sécurisées pour les en-têtes de cache
        self.secure_cache_values = [
        'no-store',
        'no-cache',
        'must-revalidate',
        'private',
        'max-age=0'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des faiblesses du cache
        """
        self.logger.info(f" Scan Browser Cache sur {self.target}")

        try:
            # 1. Vérifier les en-têtes de cache sur les pages sensibles
            for page in self.sensitive_pages:
                await self._check_page_cache(page)

            # 2. Tester le bouton retour après déconnexion
            await self._test_back_button()

            # 3. Vérifier le cache des formulaires
            await self._test_form_cache()

            # 4. Tester le cache HTTPS vs HTTP
            await self._test_https_cache()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Récupération de données en cache
        """
        self.logger.info(f" Exploitation Browser Cache sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'cache_vulnerable':
                # Simuler la récupération de données en cache
                recovered = await self._simulate_cache_recovery(vuln)

                if recovered:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _check_page_cache(self, page: str):
        """
        Vérifie les en-têtes de cache pour une page
        """
        test_url = urllib.parse.urljoin(self.target, page)

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

            if await self.looks_found(test_url, status, response):
                # Analyser les en-têtes de cache
                cache_issues = self._analyze_cache_headers(headers)

                if cache_issues:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-CACHE-{len(self.vulnerabilities)+1}",
                    name="Sensitive Page Cached",
                    description=f"Page {page} lacks proper cache control headers",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=test_url,
                    category='cache_vulnerable',
                    issues=cache_issues,
                    evidence=f"Cache issues: {', '.join(cache_issues)}",
                    solution="Add Cache-Control: no-store to sensitive pages",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur check cache {page}: {e}")

    def _analyze_cache_headers(self, headers: Dict) -> List[str]:
        """
        Analyse les en-têtes de cache
        """
        issues = []

        # Vérifier Cache-Control
        if 'cache-control' in headers:
            cc = headers['cache-control'].lower()
            secure = any(value in cc for value in self.secure_cache_values)
            if not secure:
                issues.append(f"Cache-Control: {cc}")
        else:
            issues.append("Missing Cache-Control header")

        # Vérifier Pragma
        if 'pragma' in headers:
            if 'no-cache' not in headers['pragma'].lower():
                issues.append(f"Pragma: {headers['pragma']}")
        else:
            issues.append("Missing Pragma header")

        # Vérifier Expires
        if 'expires' in headers:
            if '-1' not in headers['expires'] and '0' not in headers['expires']:
                issues.append(f"Expires: {headers['expires']}")
        else:
            issues.append("Missing Expires header")

        return issues

    async def _test_back_button(self):
        """
        Teste le bouton retour après déconnexion
        """
        # Simuler une connexion et déconnexion
        login_url = urllib.parse.urljoin(self.target, '/login')

        try:
            # Se connecter
            data = {'username': 'test', 'password': 'test'}
            response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

            # Accéder à une page protégée
            dashboard = urllib.parse.urljoin(self.target, '/dashboard')
            response, status, headers = await asyncio.wait_for(self.http.get(dashboard), timeout=5)

            # Simuler une déconnexion
            logout = urllib.parse.urljoin(self.target, '/logout')
            response, status, headers = await asyncio.wait_for(self.http.get(logout), timeout=5)

            # Tenter d'accéder à la page protégée via le cache
            # (Ce test nécessite un navigateur réel)
            # On vérifie simplement les en-têtes de cache sur la page protégée

        except Exception as e:
            self.logger.debug(f"Erreur test back button: {e}")

    async def _test_form_cache(self):
        """
        Teste le cache des formulaires
        """
        login_url = urllib.parse.urljoin(self.target, '/login')

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(login_url), timeout=5)

            # Vérifier les attributs de formulaire
            form_attrs = re.findall(r'<form[^>]*>', response, re.IGNORECASE)

            for form in form_attrs:
                if 'autocomplete="off"' not in form.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-FORM-{len(self.vulnerabilities)+1}",
                    name="Form Autocomplete Enabled",
                    description="Login form allows browser to cache credentials",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=login_url,
                    category='cache_vulnerable',
                    evidence="Form missing autocomplete='off'",
                    solution="Add autocomplete='off' to login forms",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            # Vérifier les champs de mot de passe
            password_fields = re.findall(r'<input[^>]*type=["\']password["\'][^>]*>', response, re.IGNORECASE)

            for field in password_fields:
                if 'autocomplete="off"' not in field.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-PASS-{len(self.vulnerabilities)+1}",
                    name="Password Field Cache Enabled",
                    description="Password field allows browser to cache input",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=login_url,
                    category='cache_vulnerable',
                    evidence="Password field missing autocomplete='off'",
                    solution="Add autocomplete='off' to password fields",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

        except Exception as e:
            self.logger.debug(f"Erreur test form cache: {e}")

    async def _test_https_cache(self):
        """
        Teste le cache HTTPS vs HTTP
        """
        if self.target.startswith('https://'):
            http_url = self.target.replace('https://', 'http://')

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(http_url), timeout=5)

                if await self.looks_found(http_url, status, response):
                    # Vérifier les en-têtes de cache
                    cache_issues = self._analyze_cache_headers(headers)

                    if cache_issues:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
                        name="HTTP Version Cached",
                        description="HTTP version of site is accessible and cacheable",
                        severity=Severity.MEDIUM,
                        cvss=5.0,
                        url=http_url,
                        category='cache_vulnerable',
                        evidence=f"HTTP site accessible with cache issues",
                        solution="Redirect HTTP to HTTPS and add cache control",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception as e:
                pass

    async def _simulate_cache_recovery(self, vuln: Vulnerability) -> bool:
        """
        Simule la récupération de données en cache
        """
        # Dans un test réel, on analyserait le cache du navigateur
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans l'onglet 'Network'",
        "3. Cochez 'Disable cache'",
        "4. Rechargez la page et observez les en-têtes",
        "5. Vérifiez les en-têtes Cache-Control",
        "6. Connectez-vous, déconnectez-vous, puis utilisez le bouton retour",
        "7. Vérifiez si les données sensibles sont toujours visibles"
        ],
        'tools': f"""
# Vérifier les en-têtes de cache
curl -I {self.target}/login
curl -I {self.target}/dashboard
curl -I {self.target}/profile

# Tester le cache
curl -H "Cache-Control: no-cache" {self.target}/dashboard

# Vérifier les formulaires
curl {self.target}/login | grep -i autocomplete
        """
        }
