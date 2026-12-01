# modules/idnt/idnt_03.py
"""
WSTG-IDNT-03: Test Account Provisioning Process
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse
import json
import time

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_IDNT_03(BaseModule):
    """
    Module de test du provisionnement des comptes
    Vérifie la création, modification et suppression de comptes
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Account Provisioning Process"
        self.wstg_id = "WSTG-IDNT-03"
        self.description = "Test account provisioning, modification, and deprovisioning"

        self.account_pages = [
            '/admin/users',
            '/admin/users/create',
            '/admin/users/edit',
            '/admin/users/delete',
            '/users/manage',
            '/users/create',
            '/users/edit',
            '/users/delete',
            '/account/manage',
            '/account/settings',
            '/profile/edit',
            '/profile/delete'
        ]

        self.account_operations = [
            'create', 'add', 'new',
            'edit', 'update', 'modify',
            'delete', 'remove', 'deactivate',
            'suspend', 'disable', 'enable'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du provisionnement des comptes
        """
        self.logger.info(f" Scan Account Provisioning sur {self.target}")

        try:
            admin_pages = await self._discover_account_pages()
            self.logger.info(f" {len(admin_pages)} pages de gestion trouvées")

            await self._test_unauthorized_access(admin_pages)
            await self._test_unauthorized_creation()
            await self._test_account_modification()
            await self._test_account_deletion()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Modification non autorisée de comptes
        """
        self.logger.info(f" Exploitation Account Provisioning sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'unauthorized_account_mod':
                modified = await self._attempt_account_modification(vuln)

                if modified:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _discover_account_pages(self) -> List[str]:
        """
        Découvre les pages de gestion de compte
        """
        discovered = []

        for page in self.account_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if status != 404:
                    indicators = [
                        'user management', 'account management',
                        'create user', 'edit user', 'delete user',
                        'users', 'accounts', 'manage users'
                    ]

                    response_lower = response.lower()
                    if any(ind in response_lower for ind in indicators):
                        discovered.append({
                            'url': test_url,
                            'status': status,
                            'type': self._classify_account_page(page)
                        })

            except Exception as e:
                continue

        return discovered

    def _classify_account_page(self, url: str) -> str:
        """
        Classifie le type de page de gestion
        """
        url_lower = url.lower()
        if 'create' in url_lower or 'new' in url_lower:
            return 'create'
        elif 'edit' in url_lower or 'update' in url_lower or 'modify' in url_lower:
            return 'edit'
        elif 'delete' in url_lower or 'remove' in url_lower:
            return 'delete'
        elif 'manage' in url_lower or 'users' in url_lower:
            return 'list'
        else:
            return 'unknown'

    async def _test_unauthorized_access(self, admin_pages: List[Dict]):
        """
        Teste l'accès non autorisé aux pages de gestion
        """
        for page in admin_pages:
            try:
                response, status, headers = await self.http.get(page['url'])

                if await self.looks_found(page['url'], status, response):
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-ACC-{len(self.vulnerabilities)+1}",
                        name="Unauthorized Admin Page Access",
                        description=f"Admin page {page['url']} accessible without authentication",
                        severity=Severity.CRITICAL,
                        cvss=9.0,
                        url=page['url'],
                        category='unauthorized_admin_access',
                        page_type=page['type'],
                        evidence=f"Page accessible with status {status}",
                        solution="Implement proper authentication and authorization",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _test_unauthorized_creation(self):
        """
        Teste la création de compte par non-admin
        """
        create_url = urllib.parse.urljoin(self.target, '/admin/users/create')

        try:
            data = {
                'username': 'hacker',
                'email': 'hacker@test.com',
                'password': 'Hacker123!',
                'role': 'admin'
            }

            response, status, headers = await self.http.post(create_url, data=data)

            if await self.looks_found(create_url, status, response):
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-CREATE-{len(self.vulnerabilities)+1}",
                    name="Unauthorized Account Creation",
                    description="Possible to create admin accounts without proper authorization",
                    severity=Severity.CRITICAL,
                    cvss=9.5,
                    url=create_url,
                    category='unauthorized_account_creation',
                    evidence=f"Account creation attempt returned status {status}",
                    solution="Restrict account creation to authorized users only",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_account_modification(self):
        """
        Teste la modification non autorisée de comptes
        """
        edit_url = urllib.parse.urljoin(self.target, '/admin/users/edit/1')

        try:
            data = {
                'username': 'modified',
                'email': 'modified@test.com',
                'role': 'admin'
            }

            response, status, headers = await self.http.post(edit_url, data=data)

            if await self.looks_found(edit_url, status, response):
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-MOD-{len(self.vulnerabilities)+1}",
                    name="Unauthorized Account Modification",
                    description="Possible to modify accounts without proper authorization",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=edit_url,
                    category='unauthorized_account_mod',
                    evidence=f"Account modification attempt returned status {status}",
                    solution="Verify authorization for all account modifications",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

        for user_id in [2, 3, 4, 5]:
            test_url = urllib.parse.urljoin(self.target, f'/admin/users/edit/{user_id}')

            try:
                response, status, headers = await self.http.get(test_url)

                if await self.looks_found(test_url, status, response):
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-IDOR-{len(self.vulnerabilities)+1}",
                        name="IDOR in Account Modification",
                        description=f"Possible to access edit page for user {user_id}",
                        severity=Severity.CRITICAL,
                        cvss=8.5,
                        url=test_url,
                        category='idor_modification',
                        user_id=user_id,
                        evidence=f"Edit page accessible for user {user_id}",
                        solution="Implement proper access controls for user IDs",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _test_account_deletion(self):
        """
        Teste la suppression non autorisée de comptes
        """
        delete_url = urllib.parse.urljoin(self.target, '/admin/users/delete/1')

        try:
            response, status, headers = await self.http.post(delete_url)

            if await self.looks_found(delete_url, status, response):
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-DEL-{len(self.vulnerabilities)+1}",
                    name="Unauthorized Account Deletion",
                    description="Possible to delete accounts without proper authorization",
                    severity=Severity.CRITICAL,
                    cvss=9.5,
                    url=delete_url,
                    category='unauthorized_account_deletion',
                    evidence=f"Account deletion attempt returned status {status}",
                    solution="Restrict account deletion to authorized users",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

        for user_id in [2, 3, 4, 5]:
            test_url = urllib.parse.urljoin(self.target, f'/admin/users/delete/{user_id}')

            try:
                response, status, headers = await self.http.post(test_url)

                if await self.looks_found(test_url, status, response):
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-DELIDOR-{len(self.vulnerabilities)+1}",
                        name="IDOR in Account Deletion",
                        description=f"Possible to delete user {user_id}",
                        severity=Severity.CRITICAL,
                        cvss=9.0,
                        url=test_url,
                        category='idor_deletion',
                        user_id=user_id,
                        evidence=f"Deletion successful for user {user_id}",
                        solution="Implement proper access controls for deletion",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_account_modification(self, vuln: Vulnerability) -> bool:
        """
        Tente de modifier un compte
        """
        if vuln.category == 'idor_modification' and hasattr(vuln, 'user_id'):
            test_url = urllib.parse.urljoin(self.target, f'/admin/users/edit/{vuln.user_id}')

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    user_data = re.findall(r'<input[^>]*value="([^"]+)"', response)
                    if user_data:
                        return True

            except Exception as e:
                pass

        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                "1. Connectez-vous avec un compte utilisateur normal",
                "2. Essayez d'accéder aux URLs admin:",
                " - /admin/users",
                " - /admin/users/create",
                " - /admin/users/edit/1",
                " - /admin/users/delete/1",
                "3. Tentez de modifier les IDs dans les URLs",
                "4. Essayez de créer un compte admin",
                "5. Testez la suppression d'autres comptes"
            ],
            'tools': f"""
# Test accès admin
curl -I {self.target}/admin/users
curl -I {self.target}/admin/users/create

# Test IDOR
for id in 2 3 4 5; do
        curl -I {self.target}/admin/users/edit/$id
done

# Test création compte admin
curl -X POST -d "username=admin2&password=Admin123&role=admin" {self.target}/admin/users/create

# Test suppression
for id in 2 3 4 5; do
        curl -X POST {self.target}/admin/users/delete/$id
done
        """
        }
