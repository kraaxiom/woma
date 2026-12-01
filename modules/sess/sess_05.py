# modules/sess/sess_05.py
"""
WSTG-SESS-05: Testing for Cross Site Request Forgery (CSRF)
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import html
import urllib.parse
from typing import List, Dict, Optional
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_05(BaseModule):
    """
    Module de test des vulnérabilités CSRF
    Détecte l'absence de tokens CSRF dans les formulaires sensibles
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Cross Site Request Forgery (CSRF)"
        self.wstg_id = "WSTG-SESS-05"
        self.description = "Test for CSRF vulnerabilities in sensitive forms"

        # Actions sensibles
        self.sensitive_actions = [
        '/change-password',
        '/email/change',
        '/profile/update',
        '/settings',
        '/account/delete',
        '/transfer',
        '/payment',
        '/order',
        '/admin/users/create',
        '/admin/users/delete',
        '/admin/settings',
        '/api/user/update'
        ]

        # Méthodes sensibles
        self.sensitive_methods = ['POST', 'PUT', 'DELETE', 'PATCH']

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des failles CSRF
        """
        self.logger.info(f" Scan CSRF sur {self.target}")

        try:
            # 1. Découvrir les formulaires sensibles
            forms = await self._find_sensitive_forms()
            self.logger.info(f" {len(forms)} formulaires sensibles trouvés")

            # 2. Tester chaque formulaire
            for form in forms:
                await self._test_csrf_protection(form)

            # 3. Tester les actions sensibles sans formulaire
            for action in self.sensitive_actions:
                await self._test_action_csrf(action)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Génération de POC CSRF
        """
        self.logger.info(f" Exploitation CSRF sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'csrf_vulnerable':
                # Générer un POC
                poc = await self._generate_csrf_poc(vuln)

                if poc:
                    vuln.confirmed = True
                    vuln.csrf_poc = poc
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_sensitive_forms(self) -> List[Dict]:
        """
        Trouve les formulaires sensibles
        """
        forms = []

        try:
            response, status, headers = await self.http.get(self.target)

            # Extraire tous les formulaires
            form_pattern = r'<form.*?</form>'
            for form_html in re.findall(form_pattern, response, re.DOTALL | re.IGNORECASE):
                action_match = re.search(r'action=["\']([^"\']+)["\']', form_html, re.IGNORECASE)
                method_match = re.search(r'method=["\']([^"\']+)["\']', form_html, re.IGNORECASE)

                action = action_match.group(1) if action_match else self.target
                method = method_match.group(1).upper() if method_match else 'GET'

                # Vérifier si l'action est sensible
                is_sensitive = any(sensitive in action for sensitive in self.sensitive_actions)

                if is_sensitive or method in self.sensitive_methods:
                    forms.append({
                    'url': urllib.parse.urljoin(self.target, action),
                    'method': method,
                    'html': form_html,
                    'has_csrf': self._check_csrf_token(form_html)
                    })

        except Exception as e:
            self.logger.debug(f"Erreur recherche formulaires: {e}")

        return forms

    def _check_csrf_token(self, form_html: str) -> bool:
        """
        Vérifie la présence d'un token CSRF
        """
        csrf_indicators = [
        r'name=["\']csrf',
        r'name=["\']_token',
        r'name=["\']authenticity_token',
        r'name=["\']csrf_token',
        r'name=["\']csrfmiddlewaretoken',
        r'name=["\']__RequestVerificationToken'
        ]

        for indicator in csrf_indicators:
            if re.search(indicator, form_html, re.IGNORECASE):
                return True

        return False

    async def _test_csrf_protection(self, form: Dict):
        """
        Teste la protection CSRF d'un formulaire
        """
        if not form['has_csrf']:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-FORM-{len(self.vulnerabilities)+1}",
            name="CSRF Vulnerable Form",
            description=f"Form at {form['url']} lacks CSRF protection",
            severity=Severity.HIGH,
            cvss=7.5,
            url=form['url'],
            category='csrf_vulnerable',
            method=form['method'],
            evidence="No CSRF token found in form",
            solution="Implement anti-CSRF tokens for all state-changing requests",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_action_csrf(self, action: str):
        """
        Teste une action sensible pour CSRF
        """
        test_url = urllib.parse.urljoin(self.target, action)

        try:
            # Essayer d'accéder à l'action
            response, status, headers = await self.http.get(test_url)

            if await self.looks_found(test_url, status, response):
                # Chercher des formulaires dans la page
                forms = re.findall(r'<form.*?</form>', response, re.DOTALL | re.IGNORECASE)

                for form_html in forms:
                    if not self._check_csrf_token(form_html):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-ACTION-{len(self.vulnerabilities)+1}",
                        name="CSRF Vulnerable Action",
                        description=f"Action {action} lacks CSRF protection",
                        severity=Severity.HIGH,
                        cvss=7.5,
                        url=test_url,
                        category='csrf_vulnerable',
                        evidence="No CSRF token found",
                        solution="Implement anti-CSRF tokens",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _generate_csrf_poc(self, vuln: Vulnerability) -> str:
        """
        Génère une preuve de concept CSRF
        """
        poc_html = f"""
        <html>
        <body>
        <h1>CSRF Proof of Concept</h1>
        <p>This form will automatically submit a request to {vuln.url}</p>
        <form id="csrf-form" action="{html.escape(vuln.url)}" method="POST">
        <input type="hidden" name="action" value="update" />
        <input type="hidden" name="data" value="malicious" />
        </form>
        <script>
        document.getElementById('csrf-form').submit();
        </script>
        </body>
        </html>
        """
        return poc_html

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Inspectez le formulaire à {vuln.url}",
        "2. Cherchez des champs cachés comme:",
        " - csrf_token",
        " - _token",
        " - authenticity_token",
        "3. Si aucun token n'est présent, testez avec un formulaire externe:",
        " - Créez une page HTML avec un formulaire pointant vers l'URL",
        " - Ouvrez-la dans un navigateur",
        " - Si l'action est exécutée, CSRF est confirmé"
        ],
        'tools': f"""
        # Voir le formulaire
        curl {vuln.url} | grep -i form

        # Tester sans token
        curl -X POST -d "action=test" {vuln.url}

        # POC HTML
        <html>
        <body>
        <form action="{vuln.url}" method="POST">
        <input type="submit" value="Click me">
        </form>
        </body>
        </html>
        """
        }
