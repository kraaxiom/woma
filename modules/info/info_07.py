# modules/info/info_07.py
"""
WSTG-INFO-07: Map Execution Paths Through Application
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional, Set
import urllib.parse
from collections import defaultdict, deque

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_07(BaseModule):
    """
    Module de cartographie des chemins d'exécution
    Analyse le workflow et les états de l'application
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Map Execution Paths"
        self.wstg_id = "WSTG-INFO-07"
        self.description = "Map the execution paths and states of the application"

        self.graph = {
            'nodes': set(),
            'edges': [],
            'entry_points': set(),
            'auth_points': set(),
            'workflows': {}
        }

        self.session_states = {
            'anonymous': [],
            'authenticated': [],
            'admin': [],
            'error_states': []
        }

        self.common_workflows = [
            {
                'name': 'Authentication',
                'steps': ['/login', '/authenticate', '/dashboard', '/logout']
            },
            {
                'name': 'Registration',
                'steps': ['/register', '/verify-email', '/profile']
            },
            {
                'name': 'Password Reset',
                'steps': ['/forgot-password', '/reset-password', '/login']
            },
            {
                'name': 'Checkout',
                'steps': ['/cart', '/checkout', '/payment', '/confirmation']
            },
            {
                'name': 'Profile Update',
                'steps': ['/profile', '/profile/edit', '/profile/save']
            }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Cartographie des chemins d'exécution
        """
        self.logger.info(f" Scan Map Execution Paths sur {self.target}")

        try:
            await self._build_navigation_graph()
            self.logger.info(f" {len(self.graph['nodes'])} nœuds trouvés")

            await self._identify_workflows()
            self.logger.info(f" {len(self.graph['workflows'])} workflows identifiés")

            await self._analyze_session_states()

            await self._test_direct_access()

            await self._create_path_vulnerabilities()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test des contournements de workflow
        """
        self.logger.info(f" Exploitation Map Execution Paths sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'workflow_bypass':
                bypassed = await self._attempt_workflow_bypass(vuln)

                if bypassed:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _build_navigation_graph(self):
        """
        Construit le graphe de navigation
        """
        to_visit = deque([self.target])
        visited = set()
        depth = 0
        max_depth = 0
        max_pages = 5

        while to_visit and len(visited) < max_pages and depth <= max_depth:
            level_size = len(to_visit)
            for _ in range(level_size):
                if not to_visit:
                    break
                url = to_visit.popleft()
                if url in visited:
                    continue

                try:
                    import asyncio
                    response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)
                    visited.add(url)
                    self.graph['nodes'].add(url)

                    page_type = self._classify_page(url, response, headers)
                    if page_type == 'auth':
                        self.graph['auth_points'].add(url)
                    elif page_type == 'entry':
                        self.graph['entry_points'].add(url)

                    links = self._extract_links(response, url)

                    for link in links:
                        if link not in visited and link not in to_visit:
                            if self._is_same_domain(link):
                                to_visit.append(link)
                                self.graph['edges'].append({
                                    'from': url,
                                    'to': link,
                                    'type': self._get_link_type(response, link)
                                })

                except Exception as e:
                    self.logger.debug(f"Erreur crawling {url}: {e}")

            depth += 1

    def _classify_page(self, url: str, response: str, headers: Dict) -> str:
        """
        Classifie le type de page
        """
        url_lower = url.lower()

        auth_patterns = ['login', 'signin', 'auth', 'logon', 'signin']
        if any(p in url_lower for p in auth_patterns):
            return 'auth'

        if '<form' in response.lower():
            return 'entry'

        if '404' in response or 'not found' in response.lower():
            self.session_states['error_states'].append(url)
            return 'error'

        return 'normal'

    def _extract_links(self, html: str, base_url: str) -> List[str]:
        """
        Extrait les liens d'une page
        """
        links = []
        patterns = [
            r'href=["\'](.*?)["\']',
            r'src=["\'](.*?)["\']',
            r'action=["\'](.*?)["\']'
        ]

        for pattern in patterns:
            matches = re.findall(pattern, html, re.IGNORECASE)
            for match in matches:
                if match.startswith('http'):
                    full_url = match
                elif match.startswith('/'):
                    full_url = urllib.parse.urljoin(base_url, match)
                elif match.startswith('#'):
                    continue
                else:
                    full_url = urllib.parse.urljoin(base_url, match)

                full_url = full_url.split('#')[0].split('?')[0]
                if full_url not in links:
                    links.append(full_url)

        return links

    def _is_same_domain(self, url: str) -> bool:
        """
        Vérifie si l'URL est sur le même domaine
        """
        target_domain = urllib.parse.urlparse(self.target).netloc
        url_domain = urllib.parse.urlparse(url).netloc
        return target_domain in url_domain or not url_domain

    def _get_link_type(self, html: str, link: str) -> str:
        """
        Détermine le type de lien
        """
        if 'form' in html and 'action' in html:
            return 'form'
        elif 'a href' in html:
            return 'navigation'
        else:
            return 'resource'

    async def _identify_workflows(self):
        """
        Identifie les workflows dans le graphe
        """
        for workflow in self.common_workflows:
            found_steps = []
            for step in workflow['steps']:
                for node in self.graph['nodes']:
                    if step in node:
                        found_steps.append(node)
                        break

            if len(found_steps) >= 2:
                self.graph['workflows'][workflow['name']] = {
                    'steps': found_steps,
                    'completeness': len(found_steps) / len(workflow['steps'])
                }

    async def _analyze_session_states(self):
        """
        Analyse les différents états de session
        """
        for node in list(self.graph['nodes'])[:10]:
            try:
                response, status, headers = await self.http.get(node)
                if self._is_accessible_without_auth(response, headers):
                    self.session_states['anonymous'].append(node)
            except:
                continue

        auth_cookie = {'session': 'test_session'}
        for node in self.graph['auth_points']:
            try:
                response, status, headers = await self.http.get(
                    node,
                    cookies=auth_cookie
                )
                if self._is_accessible_with_auth(response, headers):
                    self.session_states['authenticated'].append(node)
            except:
                continue

    def _is_accessible_without_auth(self, response: str, headers: Dict) -> bool:
        """
        Vérifie si une page est accessible sans authentification
        """
        if 'login' in response.lower() or 'signin' in response.lower():
            return False

        if 'www-authenticate' in headers:
            return False

        return True

    def _is_accessible_with_auth(self, response: str, headers: Dict) -> bool:
        """
        Vérifie si une page est accessible avec authentification
        """
        if '403' in response or 'forbidden' in response.lower():
            return False

        auth_content = ['dashboard', 'profile', 'account', 'welcome']
        return any(content in response.lower() for content in auth_content)

    async def _test_direct_access(self):
        """
        Teste les accès directs aux étapes intermédiaires
        """
        for workflow_name, workflow in self.graph['workflows'].items():
            steps = workflow['steps']

            for i in range(1, len(steps)):
                target_url = steps[i]

                try:
                    response, status, headers = await self.http.get(target_url)

                    if status == 200 and 'login' not in response.lower():
                        vuln = Vulnerability(
                            id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                            name="Direct Workflow Access",
                            description=f"Step {i+1} of {workflow_name} accessible directly",
                            severity=Severity.MEDIUM,
                            cvss=5.0,
                            url=target_url,
                            category='workflow_bypass',
                            workflow=workflow_name,
                            step=i+1,
                            evidence=f"Direct access to {target_url} returned {status}",
                            solution="Implement proper session state validation",
                            references=[]
                        )
                        self.vulnerabilities.append(vuln)

                except Exception as e:
                    continue

    async def _create_path_vulnerabilities(self):
        """
        Crée les vulnérabilités liées aux chemins d'exécution
        """
        for name, workflow in self.graph['workflows'].items():
            if workflow['completeness'] < 0.5:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name="Incomplete Workflow",
                    description=f"Workflow '{name}' is only {workflow['completeness']:.0%} complete",
                    severity=Severity.LOW,
                    cvss=2.0,
                    url=self.target,
                    category='workflow_issue',
                    workflow=name,
                    completeness=workflow['completeness'],
                    evidence=f"Found steps: {workflow['steps']}",
                    solution="Ensure all workflow steps are properly linked",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        for entry in list(self.graph['entry_points'])[:5]:
            if entry in self.session_states['anonymous']:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name="Unprotected Entry Point",
                    description=f"Entry point accessible without authentication: {entry}",
                    severity=Severity.MEDIUM,
                    cvss=4.0,
                    url=entry,
                    category='unprotected_entry',
                    evidence="Page accessible to anonymous users",
                    solution="Implement authentication checks on all entry points",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _attempt_workflow_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente de contourner le workflow
        """
        if hasattr(vuln, 'step') and hasattr(vuln, 'workflow'):
            workflow = self.graph['workflows'].get(vuln.workflow)
            if workflow and vuln.step < len(workflow['steps']):
                next_step = workflow['steps'][vuln.step]

                try:
                    response, status, headers = await self.http.get(next_step)
                    return status == 200 and 'login' not in response.lower()
                except:
                    pass

        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                "1. Commencez le workflow normalement",
                "2. Notez l'URL de chaque étape",
                "3. Essayez d'accéder directement à une étape avancée",
                "4. Observez si l'application vous redirige",
                "5. Si vous accédez directement, le workflow est contournable"
            ],
            'example': f"""
# Workflow normal:
1. {self.target}/login
2. {self.target}/dashboard
3. {self.target}/profile

# Test de bypass:
curl -I {self.target}/profile
# Si 200 sans authentification, vulnérable
        """
        }
