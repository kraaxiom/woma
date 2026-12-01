# modules/athz/athz_02.py
"""
WSTG-ATHZ-02: Testing for Bypassing Authorization Schema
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

class WSTG_ATHZ_02(BaseModule):
    """
    Module de test des contournements d'autorisation
    Détecte les failles permettant d'accéder à des ressources non autorisées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Bypassing Authorization Schema"
        self.wstg_id = "WSTG-ATHZ-02"
        self.description = "Test for authorization bypass vulnerabilities"

        # Pages sensibles à tester
        self.sensitive_pages = [
        '/admin',
        '/admin/dashboard',
        '/admin/users',
        '/admin/settings',
        '/admin/config',
        '/admin/panel',
        '/dashboard',
        '/profile',
        '/account',
        '/settings',
        '/user/profile',
        '/user/settings',
        '/private',
        '/secure',
        '/internal',
        '/restricted',
        '/confidential'
        ]

        # Méthodes alternatives
        self.alternative_methods = [
        ('GET', 'POST'),
        ('POST', 'GET'),
        ('GET', 'HEAD'),
        ('GET', 'PUT'),
        ('GET', 'DELETE'),
        ('GET', 'PATCH')
        ]

        # En-têtes d'autorisation
        self.auth_headers = [
        'X-Original-URL',
        'X-Rewrite-URL',
        'X-Custom-IP-Authorization',
        'X-Forwarded-For',
        'X-Forwarded-Host',
        'X-Forwarded-Server',
        'X-HTTP-Method-Override',
        'X-HTTP-Method',
        'X-Method-Override'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des contournements d'autorisation
        """
        self.logger.info(f" Scan Authorization Bypass sur {self.target}")

        try:
            # 1. Tester les méthodes HTTP alternatives
            await self._test_http_method_bypass()

            # 2. Tester les en-têtes d'autorisation
            await self._test_header_bypass()

            # 3. Tester les chemins alternatifs
            await self._test_path_bypass()

            # 4. Tester les paramètres d'URL
            await self._test_parameter_bypass()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Accès non autorisé
        """
        self.logger.info(f" Exploitation Authorization Bypass sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'bypass_possible':
                # Tenter d'accéder à la ressource
                accessed = await self._attempt_bypass(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_http_method_bypass(self):
        """
        Teste les contournements via méthodes HTTP
        """
        for original_method, alt_method in self.alternative_methods:
            for page in self.sensitive_pages[:5]:
                test_url = urllib.parse.urljoin(self.target, page)

                try:
                    # Requête avec méthode alternative
                    response, status, headers = await asyncio.wait_for(self.http.request(
                    alt_method,
                    test_url
                    ), timeout=5)

                    if await self.looks_found(test_url, status, response):
                        # Vérifier si la page est accessible
                        if self._is_sensitive_page(response):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-METHOD-{len(self.vulnerabilities)+1}",
                            name="Authorization Bypass via HTTP Method",
                            description=f"Page {page} accessible with {alt_method} instead of {original_method}",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=test_url,
                            category='bypass_possible',
                            method=alt_method,
                            evidence=f"Access granted with {alt_method} method",
                            solution="Implement proper authorization for all HTTP methods",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                except Exception as e:
                    continue

    async def _test_header_bypass(self):
        """
        Teste les contournements via en-têtes HTTP
        """
        test_values = ['127.0.0.1', 'localhost', 'admin', 'true']

        async def check_header(page, header, value):
            test_url = urllib.parse.urljoin(self.target, page)
            try:
                # Référence SANS l'en-tête falsifié : si la page est déjà
                # accessible sans rien (page publique) ou déjà un soft-404,
                # l'en-tête n'a rien "contourné" — sans cette référence, TOUTE
                # page publique légitime serait comptée comme un bypass pour
                # chacun des 4 valeurs × 8+ en-têtes testés (c'était le bug :
                # une seule page réutilisée pour 5 chemins → dizaines de faux
                # positifs dupliqués).
                baseline_resp, baseline_status, _ = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if baseline_status == 200 and self._is_sensitive_page(baseline_resp):
                    return   # déjà accessible sans l'en-tête : pas un bypass

                response, status, _ = await asyncio.wait_for(
                    self.http.get(test_url, headers={header: value}), timeout=5)
                if (await self.looks_found(test_url, status, response)
                        and self._is_sensitive_page(response)):
                    self.vulnerabilities.append(Vulnerability(
                        id=f"{self.wstg_id}-HEADER-{len(self.vulnerabilities)+1}",
                        name="Authorization Bypass via HTTP Header",
                        description=f"Access to {page} via header {header}: {value}",
                        severity=Severity.HIGH, cvss=7.5, url=test_url,
                        category='bypass_possible', header=header, header_value=value,
                        evidence=f"Accessed with header {header}={value}",
                        solution="Do not rely on headers for authorization", references=[]))
            except Exception:
                pass

        tasks = [
            check_header(page, header, value)
            for page in self.sensitive_pages[:5]
            for header in self.auth_headers
            for value in test_values
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

    def _is_sensitive_page(self, content: str) -> bool:
        """
        Détermine si le contenu correspond à une page sensible.
        Expressions volontairement multi-mots et spécifiques à un contexte
        d'administration réel — des mots isolés comme "users"/"settings"/
        "private" apparaissent sur presque n'importe quelle page publique
        (menu, footer, politique de confidentialité) et généraient des
        faux positifs massifs quand combinés à la boucle en-têtes×valeurs.
        """
        sensitive_indicators = [
        'admin panel', 'admin dashboard', 'user management',
        'system configuration', 'administrator control',
        'manage users', 'delete user', 'edit user role',
        'confidential — internal use only', 'restricted access area',
        ]

        content_lower = content.lower()
        for indicator in sensitive_indicators:
            if indicator in content_lower:
                return True

        return False

    async def _test_path_bypass(self):
        """
        Teste les contournements via chemins alternatifs
        """
        path_variations = [
        '//admin', '/./admin', '/admin%20', '/admin;.css', '/admin.json'
        ]

        async def check_path(page, variation):
            test_url = urllib.parse.urljoin(self.target, variation)
            try:
                response, status, _ = await asyncio.wait_for(self.http.get(test_url), timeout=5)
                if status == 200 and self._is_sensitive_page(response):
                    self.vulnerabilities.append(Vulnerability(
                        id=f"{self.wstg_id}-PATH-{len(self.vulnerabilities)+1}",
                        name="Authorization Bypass via Path Manipulation",
                        description=f"Access to {page} via path variation {variation}",
                        severity=Severity.HIGH, cvss=7.5, url=test_url,
                        category='bypass_possible', path_variation=variation,
                        evidence=f"Accessed with path {variation}",
                        solution="Normalize paths before authorization checks", references=[]))
            except Exception:
                pass

        tasks = [check_path(p, v) for p in self.sensitive_pages[:5] for v in path_variations]
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _test_parameter_bypass(self):
        """
        Teste les contournements via paramètres d'URL
        """
        param_variations = ['?admin=true', '?role=admin', '?authorized=1', '?access=full']

        async def check_param(page, variation):
            base_url = urllib.parse.urljoin(self.target, page)
            test_url = base_url + variation
            try:
                response, status, _ = await asyncio.wait_for(self.http.get(test_url), timeout=5)
                if status == 200 and self._is_sensitive_page(response):
                    self.vulnerabilities.append(Vulnerability(
                        id=f"{self.wstg_id}-PARAM-{len(self.vulnerabilities)+1}",
                        name="Authorization Bypass via URL Parameter",
                        description=f"Access to {page} with parameter {variation}",
                        severity=Severity.HIGH, cvss=7.5, url=test_url,
                        category='bypass_possible', parameter=variation,
                        evidence=f"Accessed with parameter {variation}",
                        solution="Do not rely on URL parameters for authorization", references=[]))
            except Exception:
                pass

        tasks = [check_param(p, v) for p in self.sensitive_pages[:5] for v in param_variations]
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _attempt_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente d'accéder à la ressource
        """
        url = vuln.url

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)
            return status == 200 and self._is_sensitive_page(response)
        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Testez différentes méthodes HTTP:",
        f" curl -X POST {self.target}/admin",
        f" curl -X PUT {self.target}/admin",
        "2. Testez les en-têtes:",
        f" curl -H 'X-Original-URL: /admin' {self.target}/",
        f" curl -H 'X-Rewrite-URL: /admin' {self.target}/",
        "3. Testez les chemins:",
        f" curl {self.target}//admin",
        f" curl {self.target}/./admin",
        f" curl {self.target}/admin/..;/admin",
        "4. Testez les paramètres:",
        f" curl {self.target}/admin?admin=true",
        f" curl {self.target}/admin?role=admin"
        ],
        'tools': f"""
# Test méthodes
curl -X POST {self.target}/admin
curl -X PUT {self.target}/admin
curl -X DELETE {self.target}/admin

# Test en-têtes
curl -H "X-Original-URL: /admin" {self.target}/
curl -H "X-Forwarded-For: 127.0.0.1" {self.target}/admin

# Test chemins
curl {self.target}//admin
curl {self.target}/./admin
curl {self.target}/admin/..;/admin

# Test paramètres
curl {self.target}/admin?admin=true
curl {self.target}/admin?role=admin
        """
        }
