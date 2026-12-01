# modules/athz/athz_03.py
"""
WSTG-ATHZ-03: Testing for Privilege Escalation
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHZ_03(BaseModule):
    """
    Module de test des élévations de privilèges
    Détecte les failles permettant de passer d'un rôle à un autre
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Privilege Escalation"
        self.wstg_id = "WSTG-ATHZ-03"
        self.description = "Test for vertical and horizontal privilege escalation"

        # Rôles à tester
        self.roles = [
        'user', 'admin', 'administrator', 'moderator',
        'manager', 'supervisor', 'root', 'guest', 'anonymous'
        ]

        # Actions sensibles
        self.sensitive_actions = [
        'delete_user',
        'create_user',
        'edit_user',
        'change_role',
        'view_all_users',
        'system_settings',
        'database_backup',
        'restore_backup',
        'execute_command',
        'upload_file',
        'delete_file'
        ]

        # Pages sensibles par rôle
        self.sensitive_pages = {
        'admin': [
        '/admin',
        '/admin/users',
        '/admin/settings',
        '/admin/config',
        '/admin/backup',
        '/admin/system'
        ],
        'user': [
        '/profile',
        '/dashboard',
        '/settings',
        '/orders',
        '/history'
        ]
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des élévations de privilèges
        """
        self.logger.info(f" Scan Privilege Escalation sur {self.target}")

        try:
            # 1. Tester l'élévation verticale (user → admin)
            await self._test_vertical_escalation()

            # 2. Tester l'élévation horizontale (user A → user B)
            await self._test_horizontal_escalation()

            # 3. Tester la manipulation de rôles
            await self._test_role_manipulation()

            # 4. Tester les actions sensibles
            await self._test_sensitive_actions()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Élévation de privilèges
        """
        self.logger.info(f" Exploitation Privilege Escalation sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'privesc_possible':
                # Tenter l'élévation de privilèges
                escalated = await self._attempt_escalation(vuln)

                if escalated:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_vertical_escalation(self):
        """
        Teste l'élévation verticale (user normal → admin)
        """
        # Simuler un utilisateur normal (via cookie ou paramètre)
        user_session = {'session': 'user_session'}

        for admin_page in self.sensitive_pages['admin']:
            test_url = urllib.parse.urljoin(self.target, admin_page)

            try:
                # Tenter d'accéder en tant qu'utilisateur normal
                response, status, headers = await asyncio.wait_for(self.http.get(
                test_url,
                cookies=user_session
                ), timeout=5)

                if await self.looks_found(test_url, status, response):
                    # Vérifier si on a accès au contenu admin — expressions
                    # multi-mots spécifiques : "users"/"settings" isolés
                    # apparaissent sur presque n'importe quelle page publique
                    # (menu, footer) et généraient des faux positifs massifs.
                    admin_indicators = ['manage users', 'admin panel', 'admin dashboard',
                                         'user management', 'system configuration']
                    response_lower = response.lower()

                    if any(ind in response_lower for ind in admin_indicators):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-VERT-{len(self.vulnerabilities)+1}",
                        name="Vertical Privilege Escalation",
                        description=f"User can access admin page {admin_page}",
                        severity=Severity.CRITICAL,
                        cvss=9.0,
                        url=test_url,
                        category='privesc_possible',
                        escalation_type='vertical',
                        evidence=f"Page accessible with user session",
                        solution="Implement proper role-based access controls",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _test_horizontal_escalation(self):
        """
        Teste l'élévation horizontale (accès aux données d'autres utilisateurs)
        """
        # IDs à tester
        test_ids = [2, 3, 4, 5, 10, 100]
        test_usernames = ['alice', 'bob', 'charlie', 'dave', 'eve']

        # Pages avec paramètres d'identification
        id_pages = [
        '/profile?id={}',
        '/user/view?id={}',
        '/account?user_id={}',
        '/api/user/{}',
        '/users/{}',
        '/user/{}',
        '/details?uid={}'
        ]

        user_session = {'session': 'user_session_1'} # Session de l'utilisateur 1

        for page_template in id_pages:
            for test_id in test_ids:
                test_url = urllib.parse.urljoin(
                self.target,
                page_template.format(test_id)
                )

                try:
                    response, status, headers = await asyncio.wait_for(self.http.get(
                    test_url,
                    cookies=user_session
                    ), timeout=5)

                    if await self.looks_found(test_url, status, response):
                        # Vérifier si on voit les données d'un autre utilisateur.
                        # "email"/"profile"/"account" isolés sont beaucoup trop
                        # génériques (présents sur quasi toute page, y compris
                        # une page de connexion/redirection) — exiger un
                        # marqueur qui référence spécifiquement CET id testé.
                        response_lower = response.lower()
                        user_indicators = [f'user {test_id}', f'"id":{test_id}', f'"id": {test_id}',
                                            f'id={test_id}"', f'uid={test_id}']

                        if any(ind in response_lower for ind in user_indicators):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-HORIZ-{len(self.vulnerabilities)+1}",
                            name="Horizontal Privilege Escalation",
                            description=f"User can access data of user {test_id}",
                            severity=Severity.HIGH,
                            cvss=8.0,
                            url=test_url,
                            category='privesc_possible',
                            escalation_type='horizontal',
                            evidence=f"Accessed user {test_id} data",
                            solution="Implement proper access controls on user IDs",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                except Exception as e:
                    continue

    async def _test_role_manipulation(self):
        """
        Teste la manipulation des rôles via paramètres
        """
        role_params = ['role', 'user_role', 'user_type', 'access', 'permission', 'group']

        # Pages de mise à jour de profil
        profile_pages = [
        '/profile/update',
        '/user/update',
        '/settings',
        '/account/edit'
        ]

        for page in profile_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            for param in role_params:
                for role in self.roles:
                    if role in ['admin', 'administrator', 'root']:
                        data = {param: role}

                        try:
                            response, status, headers = await asyncio.wait_for(self.http.post(
                            test_url,
                            data=data
                            ), timeout=5)

                            # Vérifier si le rôle a été modifié — un statut 200
                            # seul ne suffit pas (aucune vérification avant),
                            # et 'success'/'updated' seuls sont trop génériques
                            # (scripts analytics, messages d'échec contenant
                            # "update" sans "updated", etc.)
                            response_lower = response.lower()
                            role_confirmed = (
                                status == 200
                                and await self.looks_found(test_url, status, response)
                                and any(m in response_lower for m in
                                        ('role updated', 'role changed', 'permissions updated',
                                         f'"role":"{role}"', f"'role': '{role}'"))
                            )
                            if role_confirmed:
                                vuln = Vulnerability(
                                id=f"{self.wstg_id}-ROLE-{len(self.vulnerabilities)+1}",
                                name="Role Manipulation Vulnerability",
                                description=f"User can change role via parameter {param}={role}",
                                severity=Severity.CRITICAL,
                                cvss=9.5,
                                url=test_url,
                                category='privesc_possible',
                                parameter=param,
                                role=role,
                                evidence=f"Role change accepted: {param}={role}",
                                solution="Validate role changes server-side",
                                references=[]
                                )
                                self.vulnerabilities.append(vuln)

                        except Exception as e:
                            continue

    async def _test_sensitive_actions(self):
        """
        Teste l'accès à des actions sensibles
        """
        # Endpoints d'actions
        action_endpoints = [
        '/admin/users/delete/1',
        '/admin/users/create',
        '/admin/backup',
        '/admin/system/shutdown',
        '/api/admin/execute',
        '/admin/config/update'
        ]

        user_session = {'session': 'user_session'}

        for endpoint in action_endpoints:
            test_url = urllib.parse.urljoin(self.target, endpoint)

            try:
                # Tenter en GET
                response, status, headers = await asyncio.wait_for(self.http.get(
                test_url,
                cookies=user_session
                ), timeout=5)

                if await self.looks_found(test_url, status, response):
                    # Vérifier si l'action est accessible
                    for action in self.sensitive_actions:
                        if action in response.lower():
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-ACTION-{len(self.vulnerabilities)+1}",
                            name="Sensitive Action Accessible",
                            description=f"User can access sensitive action {endpoint}",
                            severity=Severity.CRITICAL,
                            cvss=9.0,
                            url=test_url,
                            category='privesc_possible',
                            action=endpoint,
                            evidence=f"Action accessible with user session",
                            solution="Restrict sensitive actions to admin only",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)
                            break

                # Tenter en POST
                response, status, headers = await asyncio.wait_for(self.http.post(
                test_url,
                data={'confirm': 'yes'},
                cookies=user_session
                ), timeout=5)

                # 'success'/'done' seuls sont bien trop génériques pour une
                # CRITICAL (présents sur d'innombrables pages sans rapport) —
                # exiger en plus l'absence de soft-404 sur cette action devinée.
                if (await self.looks_found(test_url, status, response)
                        and ('success' in response.lower() or 'done' in response.lower())):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-POST-{len(self.vulnerabilities)+1}",
                    name="Sensitive POST Action Accessible",
                    description=f"User can execute POST action {endpoint}",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=test_url,
                    category='privesc_possible',
                    action=endpoint,
                    evidence=f"POST action executed with user session",
                    solution="Check authorization for all HTTP methods",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_escalation(self, vuln: Vulnerability) -> bool:
        """
        Tente une élévation de privilèges
        """
        url = vuln.url

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)

            # Vérifier si on a accès à des fonctionnalités admin
            admin_indicators = ['users', 'settings', 'admin', 'configuration']
            response_lower = response.lower()

            admin_count = sum(1 for ind in admin_indicators if ind in response_lower)
            return admin_count >= 2

        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Connectez-vous avec un compte utilisateur normal",
        "2. Tentez d'accéder à des pages admin:",
        f" {self.target}/admin",
        f" {self.target}/admin/users",
        "3. Tentez d'accéder aux données d'autres utilisateurs:",
        f" {self.target}/profile?id=2",
        f" {self.target}/user/3",
        "4. Essayez de modifier votre rôle:",
        f" POST /profile/update avec role=admin",
        "5. Testez des actions sensibles:",
        f" {self.target}/admin/users/delete/1"
        ],
        'tools': f"""
# Test accès admin
curl -b "session=user_session" {self.target}/admin

# Test horizontal
for id in 2 3 4 5; do
        curl -b "session=user_session" {self.target}/profile?id=$id
done

# Test manipulation rôle
curl -X POST -b "session=user_session" -d "role=admin" {self.target}/profile/update

# Test actions sensibles
curl -X POST -b "session=user_session" -d "confirm=yes" {self.target}/admin/users/delete/1
        """
        }
