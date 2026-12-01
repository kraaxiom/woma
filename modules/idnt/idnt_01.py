# modules/idnt/idnt_01.py
"""
WSTG-IDNT-01: Test Role Definitions
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_IDNT_01(BaseModule):
    """
    Module de test des définitions de rôles
    Vérifie la séparation des privilèges et la gestion des rôles
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Role Definitions"
        self.wstg_id = "WSTG-IDNT-01"
        self.description = "Test role definitions and privilege separation"

        self.common_roles = [
            'admin', 'administrator', 'superadmin', 'root',
            'user', 'member', 'guest', 'anonymous',
            'manager', 'moderator', 'editor', 'author',
            'contributor', 'subscriber', 'customer', 'client'
        ]

        self.sensitive_pages = {
            'admin': [
                '/admin', '/administrator', '/admin/dashboard',
                '/admin/users', '/admin/settings', '/admin/config',
                '/admin/logs', '/admin/backup', '/admin/system'
            ],
            'user': [
                '/profile', '/account', '/dashboard',
                '/orders', '/history', '/settings'
            ],
            'guest': [
                '/', '/index', '/home', '/about', '/contact'
            ]
        }

        self.privilege_indicators = {
            # Mots isolés retirés ("admin" apparaît dans un simple lien
            # mailto:admin@site.com, "root" dans un article technique...) —
            # expressions multi-mots nettement plus spécifiques à un vrai
            # panneau d'administration.
            'admin': [
                'admin panel', 'admin dashboard', 'administrator panel',
                'delete user', 'create user', 'system settings'
            ],
            'user': [
                'my orders', 'my history', 'my account settings'
            ]
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse des définitions de rôles
        """
        self.logger.info(f" Scan Role Definitions sur {self.target}")

        try:
            roles = await self._discover_roles()
            self.logger.info(f" {len(roles)} rôles potentiels trouvés")

            for role in roles:
                await self._test_role_access(role)

            await self._check_privilege_separation()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test d'élévation de privilèges
        """
        self.logger.info(f" Exploitation Role Definitions sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'privilege_escalation':
                escalated = await self._attempt_privilege_escalation(vuln)

                if escalated:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _discover_roles(self) -> List[Dict]:
        """
        Découvre les rôles potentiels
        """
        roles = []

        try:
            response, status, headers = await self.http.get(self.target)

            for role in self.common_roles:
                if role in response.lower():
                    context = self._find_role_context(response, role)
                    if context:
                        roles.append({
                            'name': role,
                            'context': context,
                            'source': 'html'
                        })

            if 'set-cookie' in headers:
                cookie = headers['set-cookie']
                for role in self.common_roles:
                    if role in cookie.lower():
                        roles.append({
                            'name': role,
                            'context': 'cookie',
                            'source': cookie[:100]
                        })

            if '?' in self.target:
                params = urllib.parse.parse_qs(self.target.split('?')[1])
                for param, values in params.items():
                    for role in self.common_roles:
                        if role in param.lower() or any(role in v.lower() for v in values):
                            roles.append({
                                'name': role,
                                'context': 'url_parameter',
                                'parameter': param,
                                'values': values
                            })

        except Exception as e:
            self.logger.debug(f"Erreur découverte rôles: {e}")

        return roles

    def _find_role_context(self, html: str, role: str) -> Optional[str]:
        """
        Trouve le contexte d'un rôle dans le HTML
        """
        patterns = [
            f'class=["\'].*?{role}.*?["\']',
            f'id=["\'].*?{role}.*?["\']',
            f'data-role=["\']{role}["\']',
            f'>\\s*{role}\\s*<',
            f'value=["\']{role}["\']',
            f'name=["\']{role}["\']'
        ]

        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return match.group(0)

        return None

    async def _test_role_access(self, role: Dict):
        """
        Teste l'accès aux pages selon un rôle
        """
        role_name = role['name']

        if role_name in ['admin', 'administrator', 'superadmin', 'root']:
            for page in self.sensitive_pages['admin']:
                test_url = urllib.parse.urljoin(self.target, page)

                try:
                    response, status, headers = await self.http.get(test_url)

                    if await self.looks_found(test_url, status, response):
                        is_admin_page = any(
                            ind in response.lower()
                            for ind in self.privilege_indicators['admin']
                        )

                        if is_admin_page:
                            vuln = Vulnerability(
                                id=f"{self.wstg_id}-ADMIN-{len(self.vulnerabilities)+1}",
                                name="Admin Page Accessible",
                                description=f"Admin page {page} is accessible without proper role validation",
                                severity=Severity.HIGH,
                                cvss=7.0,
                                url=test_url,
                                category='admin_access',
                                role=role_name,
                                evidence=f"Page accessible with role context: {role.get('context', 'unknown')}",
                                solution="Implement proper role-based access controls",
                                references=[]
                            )
                            self.vulnerabilities.append(vuln)

                except Exception as e:
                    continue

    async def _check_privilege_separation(self):
        """
        Vérifie la séparation des privilèges
        """
        role_params = ['role', 'user_role', 'user_type', 'access', 'privilege']

        for param in role_params:
            test_url = f"{self.target}?{param}=admin"

            try:
                response, status, headers = await self.http.get(test_url)

                if 'admin' in response.lower() or any(ind in response.lower() for ind in self.privilege_indicators['admin']):
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-PARAM-{len(self.vulnerabilities)+1}",
                        name="Role Parameter Injection",
                        description=f"Role can be manipulated via parameter '{param}'",
                        severity=Severity.CRITICAL,
                        cvss=8.5,
                        url=test_url,
                        category='privilege_escalation',
                        parameter=param,
                        evidence=f"Setting {param}=admin changes response",
                        solution="Do not rely on client-side parameters for role assignment",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_privilege_escalation(self, vuln: Vulnerability) -> bool:
        """
        Tente une élévation de privilèges
        """
        if hasattr(vuln, 'parameter'):
            test_roles = ['admin', 'superadmin', 'root', 'administrator']

            for role in test_roles:
                test_url = f"{self.target}?{vuln.parameter}={role}"

                try:
                    response, status, headers = await self.http.get(test_url)

                    admin_indicators = ['dashboard', 'admin panel', 'user management']
                    if any(ind in response.lower() for ind in admin_indicators):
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
                "1. Identifiez les différents rôles dans l'application",
                "2. Créez des comptes avec différents rôles",
                "3. Testez l'accès aux pages sensibles avec chaque rôle",
                "4. Essayez de manipuler les paramètres de rôle:",
                " - ?role=admin",
                " - ?user_type=administrator",
                " - ?access=full",
                "5. Vérifiez les cookies de session: contiennent-ils le rôle ?",
                "6. Tentez d'accéder directement aux URLs admin"
            ],
            'tools': f"""
# Test accès admin sans authentification
curl -I {self.target}/admin

# Test manipulation de rôle
curl '{self.target}?role=admin'
curl '{self.target}?user_type=administrator'

# Vérification des cookies
curl -I {self.target} | grep -i set-cookie

# Test avec différents en-têtes
curl -H "X-Role: admin" {self.target}
curl -H "X-User-Type: administrator" {self.target}
        """
        }
