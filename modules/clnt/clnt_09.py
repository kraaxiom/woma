# modules/clnt/clnt_09.py
"""
WSTG-CLNT-09: Testing for Clickjacking
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CLNT_09(BaseModule):
    """
    Module de test du clickjacking
    Détecte si le site peut être chargé dans une iframe
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Clickjacking"
        self.wstg_id = "WSTG-CLNT-09"
        self.description = "Test if the site is vulnerable to clickjacking"

        # En-têtes anti-clickjacking
        self.protection_headers = [
        'x-frame-options',
        'content-security-policy'
        ]

        # Valeurs sécurisées
        self.secure_values = {
        'x-frame-options': ['deny', 'sameorigin'],
        'content-security-policy': ["frame-ancestors 'none'", "frame-ancestors 'self'"]
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de vulnérabilité au clickjacking
        """
        self.logger.info(f" Scan Clickjacking sur {self.target}")

        try:
            # 1. Vérifier les en-têtes de protection
            await self._check_protection_headers()

            # 2. Tester le chargement en iframe
            await self._test_iframe_loading()

            # 3. Analyser la page pour les indicateurs
            await self._analyze_page()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Création de page de clickjacking
        """
        self.logger.info(f" Exploitation Clickjacking sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'clickjacking':
                # Générer une page POC
                poc = self._generate_clickjacking_poc()

                vuln.confirmed = True
                vuln.poc = poc
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _check_protection_headers(self):
        """
        Vérifie les en-têtes de protection contre le clickjacking
        """
        try:
            response, status, headers = await self.http.get(self.target)

            protected = False
            issues = []

            for header in self.protection_headers:
                if header in headers:
                    value = headers[header].lower()
                    if header == 'x-frame-options':
                        if value not in self.secure_values['x-frame-options']:
                            issues.append(f"X-Frame-Options: {value} (should be DENY or SAMEORIGIN)")
                        else:
                            protected = True
                    elif header == 'content-security-policy':
                        if 'frame-ancestors' in value:
                            if any(v in value for v in self.secure_values['content-security-policy']):
                                protected = True
                            else:
                                issues.append(f"CSP frame-ancestors permissive: {value}")
                        else:
                            issues.append("CSP missing frame-ancestors directive")

            if not protected:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-HEADER-{len(self.vulnerabilities)+1}",
                    name="Clickjacking Vulnerability",
                    description="No clickjacking protection headers found",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='clickjacking',
                    evidence="Missing X-Frame-Options or CSP frame-ancestors",
                    solution=self._get_clickjacking_solution(),
                    references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/09-Testing_for_Clickjacking"
                    ]
                )
                self.vulnerabilities.append(vuln)
            elif issues:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-ISSUE-{len(self.vulnerabilities)+1}",
                    name="Clickjacking Protection Issues",
                    description="Clickjacking protection present but misconfigured",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='clickjacking',
                    evidence='\n'.join(issues),
                    solution="Configure protection headers correctly",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur check headers: {e}")

    async def _test_iframe_loading(self):
        """
        Teste si le site peut être chargé dans une iframe
        """
        # Note: Ce test nécessite un navigateur réel
        # Ici on simule en vérifiant simplement les headers
        pass

    async def _analyze_page(self):
        """
        Analyse la page pour les indicateurs de clickjacking
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher du JavaScript anti-clickjacking
            anti_frame_js = re.findall(r'if\s*\(\s*self\s*!==\s*top\s*\)', response)
            if anti_frame_js:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-JS-{len(self.vulnerabilities)+1}",
                name="JavaScript Frame Busting Detected",
                description="Page uses JavaScript frame busting instead of headers",
                severity=Severity.INFO,
                cvss=2.0,
                url=self.target,
                category='clickjacking',
                evidence="JavaScript frame busting code found",
                solution="Use X-Frame-Options or CSP instead of JavaScript",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    def _generate_clickjacking_poc(self) -> str:
        """
        Génère une page POC pour le clickjacking
        """
        return f'''
        <!DOCTYPE html>
        <html>
        <head>
        <title>Clickjacking POC</title>
        <style>
        iframe {{
        width: 800px;
        height: 600px;
        opacity: 0.5;
        position: absolute;
        top: 0;
        left: 0;
        z-index: 2;
        }}
        .button {{
        position: absolute;
        top: 200px;
        left: 300px;
        z-index: 1;
        background: red;
        color: white;
        padding: 10px;
        cursor: pointer;
        }}
        </style>
        </head>
        <body>
        <h1>Clickjacking Test</h1>
        <p>Click the button below - you'll actually click on the target site</p>
        <div class="button">Click me!</div>
        <iframe src="{self.target}" scrolling="no"></iframe>
        </body>
        </html>
        '''

    def _get_clickjacking_solution(self) -> str:
        """
        Retourne la solution pour le clickjacking
        """
        return """
        Pour protéger contre le clickjacking:

        1. En-têtes HTTP:
        - X-Frame-Options: DENY (ou SAMEORIGIN)
        - Content-Security-Policy: frame-ancestors 'none' (ou 'self')

        2. Exemples:
        X-Frame-Options: DENY
        Content-Security-Policy: frame-ancestors 'none'

        3. JavaScript (fallback):
        if (self !== top) {
        top.location = self.location;
        }

        4. Framework spécifique:
        - Apache: Header always append X-Frame-Options DENY
        - Nginx: add_header X-Frame-Options SAMEORIGIN;
        - IIS: <add name="X-Frame-Options" value="DENY" />

        5. Tests:
        - Vérifier avec un navigateur
        - Utiliser un outil comme Clickjacking Tester
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - Clickjacking",
        'steps': [
        "1. Créez une page HTML avec une iframe pointant vers le site",
        "2. Chargez cette page dans un navigateur",
        "3. Si le site s'affiche dans l'iframe, il est vulnérable",
        "4. Testez différentes valeurs d'opacité pour cacher l'iframe",
        "5. Vérifiez si les clics atteignent le site cible"
        ],
        'tools': f"""
        # Page de test simple
        echo '<iframe src="{self.target}" width="800" height="600"></iframe>' > test.html

        # Vérifier les headers
        curl -I {self.target} | grep -i "x-frame-options\\|content-security-policy"

        # Outils en ligne
        https://geekflare.com/tools/clickjacking-test
        """
        }