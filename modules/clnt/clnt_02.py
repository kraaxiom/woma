# modules/clnt/clnt_02.py
"""
WSTG-CLNT-02: Testing for JavaScript Execution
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

class WSTG_CLNT_02(BaseModule):
    """
    Module de test de l'exécution JavaScript
    Détecte les endroits où du JavaScript peut être injecté et exécuté
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for JavaScript Execution"
        self.wstg_id = "WSTG-CLNT-02"
        self.description = "Test for JavaScript execution vulnerabilities"

        # Points d'injection JavaScript
        self.js_injection_points = [
        'javascript:',
        'onload=',
        'onerror=',
        'onclick=',
        'onmouseover=',
        'onfocus=',
        'onblur=',
        'onchange=',
        'onsubmit=',
        'onreset=',
        'onselect=',
        'onabort='
        ]

        # Payloads JavaScript
        self.js_payloads = [
        'javascript:alert(1)',
        'javascript:alert(document.domain)',
        'javascript:alert(document.cookie)',
        'javascript:window.location="http://evil.com"',
        'javascript:document.write("HACKED")',
        'alert(1)',
        'alert(document.domain)',
        'prompt(1)',
        'confirm(1)',
        'window.location="http://evil.com"',
        'document.location="http://evil.com"'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Recherche de points d'injection JavaScript
        """
        self.logger.info(f" Scan JavaScript Execution sur {self.target}")

        try:
            # 1. Récupérer le HTML
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # 2. Chercher des attributs d'événements
            await self._check_event_attributes(response)

            # 3. Chercher des URLs javascript:
            await self._check_javascript_urls(response)

            # 4. Tester les paramètres
            await self._test_parameters()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Exécution JavaScript confirmée
        """
        self.logger.info(f" Exploitation JavaScript Execution sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'js_injection':
                # Tester avec un payload plus agressif
                test_url = self._build_js_test_url(vuln)

                try:
                    response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                    if 'alert(1)' in response or 'HACKED' in response:
                        vuln.confirmed = True
                        vuln.severity = Severity.CRITICAL
                        vuln.cvss = 8.5
                        vuln.test_url = test_url
                        vuln.manual_check = self._get_manual_verification(vuln)
                        confirmed.append(vuln)

                except Exception as e:
                    continue

        return confirmed

    async def _check_event_attributes(self, html: str):
        """
        Vérifie la présence d'attributs d'événements
        """
        for event in self.js_injection_points:
            pattern = fr'{event}=["\']([^"\']*)["\']'
            matches = re.findall(pattern, html, re.IGNORECASE)

            for match in matches:
                if match and 'alert' not in match: # Ignorer les tests existants
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-EVENT-{len(self.vulnerabilities)+1}",
                    name="JavaScript Event Handler Found",
                    description=f"Found {event} event handler that may execute JavaScript",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=self.target,
                    category='js_event',
                    event=event,
                    value=match[:100],
                    evidence=f"{event}={match[:100]}",
                    solution="Ensure event handlers don't contain untrusted code",
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/02-Testing_for_JavaScript_Execution"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

    async def _check_javascript_urls(self, html: str):
        """
        Vérifie les URLs javascript:
        """
        pattern = r'href=["\']javascript:([^"\']*)["\']'
        matches = re.findall(pattern, html, re.IGNORECASE)

        for match in matches:
            if match:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-JSURL-{len(self.vulnerabilities)+1}",
                name="JavaScript URL Found",
                description="Found javascript: URL that may execute code",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=self.target,
                category='js_injection',
                javascript_code=match[:100],
                evidence=f"javascript:{match[:100]}",
                solution="Avoid using javascript: URLs, use proper event handlers instead",
                references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _test_parameters(self):
        """
        Teste les paramètres pour l'exécution JavaScript
        """
        if '?' not in self.target:
            return

        base, query = self.target.split('?', 1)
        params = query.split('&')

        for param in params:
            if '=' in param:
                name, value = param.split('=', 1)

                for payload in self.js_payloads[:5]:
                    test_url = f"{base}?{name}={urllib.parse.quote(payload)}"

                    try:
                        response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                        if payload in response:
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-PARAM-{len(self.vulnerabilities)+1}",
                            name="JavaScript Execution via Parameter",
                            description=f"Parameter '{name}' reflects JavaScript payload",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=test_url,
                            category='js_injection',
                            parameter=name,
                            payload=payload[:50],
                            evidence=f"Payload reflected: {payload[:100]}",
                            solution="Validate and encode all user input",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)
                            break

                    except Exception as e:
                        continue

    def _build_js_test_url(self, vuln: Vulnerability) -> str:
        """
        Construit une URL pour tester l'exécution JavaScript
        """
        if hasattr(vuln, 'parameter'):
            return f"{vuln.url}?{vuln.parameter}=javascript:alert(1)"
        return f"{self.target}?q=javascript:alert(1)"

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - JavaScript Execution",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Testez les entrées avec: javascript:alert(1)",
        "3. Testez les événements: onmouseover=alert(1)",
        "4. Vérifiez si le code s'exécute",
        "5. Testez dans les paramètres d'URL"
        ],
        'tools': f"""
# Test URL javascript:
curl "{self.target}?q=javascript:alert(1)"

# Test paramètre
curl "{self.target}?q=<script>alert(1)</script>"

# Test événement
curl "{self.target}?q=\" onmouseover=alert(1)"
        """
        }
