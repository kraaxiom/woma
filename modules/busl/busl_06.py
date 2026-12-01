# modules/busl/busl_06.py
"""
WSTG-BUSL-06: Testing for the Circumvention of Work Flows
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

class WSTG_BUSL_06(BaseModule):
    """
    Module de test du contournement de workflows
    Détecte si des étapes peuvent être sautées ou réordonnées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for the Circumvention of Work Flows"
        self.wstg_id = "WSTG-BUSL-06"
        self.description = "Test if workflow steps can be bypassed or reordered"

        # Workflows courants
        self.workflows = {
        'checkout': {
        'steps': [
        '/cart',
        '/checkout',
        '/payment',
        '/confirmation'
        ],
        'params': ['step', 'stage', 'page']
        },
        'registration': {
        'steps': [
        '/register',
        '/verify-email',
        '/profile',
        '/welcome'
        ],
        'params': ['step', 'stage']
        },
        'password_reset': {
        'steps': [
        '/forgot-password',
        '/reset-password',
        '/success'
        ],
        'params': ['token', 'step']
        },
        'onboarding': {
        'steps': [
        '/welcome',
        '/account-setup',
        '/preferences',
        '/complete'
        ],
        'params': ['step', 'progress']
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du contournement de workflows
        """
        self.logger.info(f" Scan Workflow Circumvention sur {self.target}")

        try:
            # 1. Identifier les workflows
            detected_workflows = await self._detect_workflows()
            self.logger.info(f" {len(detected_workflows)} workflows détectés")

            # 2. Tester chaque workflow
            for workflow_name, workflow_info in detected_workflows.items():
                await self._test_workflow_bypass(workflow_name, workflow_info)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement de workflow
        """
        self.logger.info(f" Exploitation Workflow Circumvention sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'workflow_bypass':
                # Tenter un contournement avancé
                bypassed = await self._attempt_workflow_bypass(vuln)

                if bypassed:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _detect_workflows(self) -> Dict:
        """
        Détecte les workflows présents
        """
        detected = {}

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            for workflow_name, workflow_info in self.workflows.items():
                found_steps = []

                for step in workflow_info['steps']:
                    test_url = urllib.parse.urljoin(self.target, step)

                    try:
                        step_response, step_status, _ = await asyncio.wait_for(self.http.get(test_url), timeout=5)
                        if step_status != 404:
                            found_steps.append(step)
                    except:
                        continue

                if len(found_steps) >= 2:
                    detected[workflow_name] = {
                    'steps': found_steps,
                    'params': workflow_info['params'],
                    'urls': [urllib.parse.urljoin(self.target, s) for s in found_steps]
                    }

        except Exception as e:
            self.logger.debug(f"Erreur détection workflows: {e}")

        return detected

    async def _test_workflow_bypass(self, workflow_name: str, workflow_info: Dict):
        """
        Teste le contournement d'un workflow
        """
        steps = workflow_info['urls']
        params = workflow_info['params']

        # Tester l'accès direct aux étapes avancées
        for i, step_url in enumerate(steps[1:], 1):
            try:
                response, status, headers = await asyncio.wait_for(self.http.get(step_url), timeout=5)

                if status == 200:
                    # Vérifier si on a accédé sans les étapes précédentes
                    if not self._requires_previous_steps(response):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-{workflow_name}-{len(self.vulnerabilities)+1}",
                        name=f"Workflow Bypass - {workflow_name}",
                        description=f"Step {i+1} of {workflow_name} accessible directly",
                        severity=Severity.HIGH,
                        cvss=7.5,
                        url=step_url,
                        category='workflow_bypass',
                        workflow=workflow_name,
                        step=i+1,
                        evidence=f"Direct access to {step_url} returned 200",
                        solution="Implement proper session state validation",
                        references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows"
                        ]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

        # Tester les paramètres de step
        for step_url in steps:
            for param in params:
                # Tester différentes valeurs de step
                for value in ['final', 'complete', 'done', '3', '4', '5', '99']:
                    test_url = f"{step_url}?{param}={value}"

                    try:
                        response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                        if await self.looks_found(test_url, status, response):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-PARAM-{len(self.vulnerabilities)+1}",
                            name=f"Workflow Parameter Manipulation",
                            description=f"Workflow can be advanced via {param}={value}",
                            severity=Severity.MEDIUM,
                            cvss=5.0,
                            url=test_url,
                            category='workflow_bypass',
                            workflow=workflow_name,
                            parameter=param,
                            value=value,
                            evidence=f"Parameter {param}={value} accepted",
                            solution="Validate workflow state server-side",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    def _requires_previous_steps(self, response: str) -> bool:
        """
        Vérifie si la réponse indique que des étapes précédentes sont requises
        """
        indicators = [
        'please complete previous',
        'step 1 first',
        'you must complete',
        'not allowed',
        'please start from',
        'cannot access directly',
        'invalid workflow',
        'session expired',
        'please login'
        ]

        response_lower = response.lower()
        for indicator in indicators:
            if indicator in response_lower:
                return True

        return False

    async def _attempt_workflow_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente un contournement avancé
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
        f"1. Identifiez les étapes du workflow",
        f"2. Essayez d'accéder directement à l'étape avancée: {vuln.url}",
        "3. Notez la réponse",
        "4. Si vous accédez sans redirection, le workflow est contournable",
        "5. Testez différents paramètres: ?step=3, ?stage=complete",
        "6. Vérifiez si les URLs sont prévisibles"
        ],
        'tools': f"""
        # Test accès direct
        curl -I {vuln.url}

        # Test paramètres
        curl -I "{vuln.url}?step=final"
        curl -I "{vuln.url}?stage=complete"

        # Vérifier la séquence complète
        curl -I {vuln.url.split('/step')[0]}/step1
        curl -I {vuln.url.split('/step')[0]}/step2
        curl -I {vuln.url.split('/step')[0]}/step3
        """
        }
