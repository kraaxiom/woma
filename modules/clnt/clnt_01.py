# modules/clnt/clnt_01.py
"""
WSTG-CLNT-01: Testing for DOM-Based Cross Site Scripting
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
import urllib.parse
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CLNT_01(BaseModule):
    """
    Module de test des XSS basés sur le DOM
    Détecte les vulnérabilités dans le code JavaScript côté client
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for DOM-Based Cross Site Scripting"
        self.wstg_id = "WSTG-CLNT-01"
        self.description = "Test for DOM-based XSS vulnerabilities in client-side JavaScript"

        # Sources DOM (endroits où l'entrée utilisateur entre)
        self.dom_sources = [
        'document.URL',
        'document.documentURI',
        'document.URLUnencoded',
        'document.baseURI',
        'location',
        'location.href',
        'location.search',
        'location.hash',
        'location.pathname',
        'document.referrer',
        'window.name',
        'document.cookie',
        'localStorage',
        'sessionStorage',
        'postMessage'
        ]

        # Sinks dangereux (endroits où l'entrée est exécutée)
        self.dom_sinks = [
        'document.write',
        'document.writeln',
        'innerHTML',
        'outerHTML',
        'insertAdjacentHTML',
        'eval',
        'setTimeout',
        'setInterval',
        'Function',
        'execScript',
        'crypto.generateCRMFRequest',
        'ScriptElement.src',
        'ScriptElement.text',
        'ScriptElement.textContent',
        'ScriptElement.innerText',
        'anchor.href',
        'iframe.src',
        'embed.src',
        'object.data',
        'link.href',
        'base.href'
        ]

        # Patterns de détection
        self.detection_patterns = [
        (r'location\s*\.\s*hash', 'location.hash source'),
        (r'location\s*\.\s*search', 'location.search source'),
        (r'document\s*\.\s*URL', 'document.URL source'),
        (r'document\s*\.\s*cookie', 'document.cookie source'),
        (r'innerHTML\s*=', 'innerHTML sink'),
        (r'outerHTML\s*=', 'outerHTML sink'),
        (r'document\.write\s*\(', 'document.write sink'),
        (r'eval\s*\(', 'eval sink'),
        (r'setTimeout\s*\(', 'setTimeout sink'),
        (r'setInterval\s*\(', 'setInterval sink'),
        (r'Function\s*\(', 'Function constructor sink')
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse du JavaScript pour trouver des DOM XSS
        """
        self.logger.info(f" Scan DOM XSS sur {self.target}")

        try:
            # 1. Récupérer le HTML et extraire le JavaScript
            html_content, js_files = await self._collect_javascript()
            self.logger.info(f" {len(js_files)} fichiers JS trouvés")

            # 2. Analyser le JavaScript inline
            await self._analyze_javascript(html_content, 'inline')

            # 3. Analyser les fichiers JS externes
            for js_url in js_files:
                await self._analyze_external_js(js_url)

                # 4. Tester les sinks identifiés
                await self._test_dom_sinks()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirmation des DOM XSS
        """
        self.logger.info(f" Exploitation DOM XSS sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Construire une URL avec payload
            test_url = self._build_dom_payload_url(vuln)

            try:
                response, status, headers = await self.http.get(test_url)

                # Vérifier si le payload s'est exécuté
                if self._check_payload_execution(response):
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.5
                    vuln.test_url = test_url
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

            except Exception as e:
                continue

            return confirmed

    async def _collect_javascript(self) -> tuple:
        """
        Collecte tout le JavaScript de la page
        """
        js_files = []

        try:
            response, status, headers = await self.http.get(self.target)

            # Extraire les URLs des fichiers JS
            import re
            script_pattern = r'<script[^>]*src=["\']([^"\']+)["\']'
            js_matches = re.findall(script_pattern, response, re.IGNORECASE)

            for match in js_matches:
                if match.startswith('http'):
                    js_url = match
                else:
                    js_url = urllib.parse.urljoin(self.target, match)
                    js_files.append(js_url)

            return response, js_files

        except Exception as e:
            self.logger.debug(f"Erreur collecte JavaScript: {e}")
            return '', []

    async def _analyze_javascript(self, js_code: str, source: str):
        """
        Analyse du code JavaScript à la recherche de patterns DOM XSS
        """
        for pattern, description in self.detection_patterns:
            matches = re.findall(pattern, js_code, re.IGNORECASE)
            if matches:
                for match in matches[:3]: # Limiter
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-{hash(match) % 10000}",
                    name="Potential DOM XSS Pattern",
                    description=f"Found {description} in {source} JavaScript",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='dom_xss_pattern',
                    pattern=description,
                    evidence=match[:200],
                    solution="Sanitize user input and avoid using dangerous sinks",
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

    async def _analyze_external_js(self, js_url: str):
        """
        Analyse un fichier JavaScript externe
        """
        try:
            response, status, headers = await self.http.get(js_url)
            if status == 200:
                await self._analyze_javascript(response, f"external ({js_url})")
        except Exception as e:
            self.logger.debug(f"Erreur analyse JS externe {js_url}: {e}")

    async def _test_dom_sinks(self):
        """
        Teste les sinks identifiés avec des payloads
        """
        test_payloads = [
        ('#<img src=x onerror=alert(1)>', 'hash'),
        ('?q=<script>alert(1)</script>', 'search'),
        ('#/path/<script>alert(1)</script>', 'path'),
        ('?<svg onload=alert(1)>', 'search')
        ]

        for payload, source in test_payloads:
            test_url = self.target + payload

            try:
                response, status, headers = await self.http.get(test_url)

                # Chercher des indicateurs d'exécution
                if 'alert(1)' in response and '<script>' in response:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-SINK-{len(self.vulnerabilities)+1}",
                    name="DOM XSS via URL Parameter",
                    description=f"Potential DOM XSS via {source} parameter",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=test_url,
                    category='dom_xss_test',
                    evidence=f"Payload reflected: {payload}",
                    solution="Validate and sanitize all URL parameters",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    def _build_dom_payload_url(self, vuln: Vulnerability) -> str:
        """
        Construit une URL avec payload pour tester DOM XSS
        """
        base = self.target.split('#')[0].split('?')[0]

        # Payloads DOM XSS courants
        payloads = [
        '#<img src=x onerror=alert(document.domain)>',
        '#<script>alert(document.domain)</script>',
        '?q=<svg onload=alert(1)>',
        '#/path/<script>alert(1)</script>'
        ]

        return base + payloads[0]

    def _check_payload_execution(self, response: str) -> bool:
        """
        Vérifie si un payload DOM XSS s'est exécuté
        """
        indicators = [
        'alert(document.domain)',
        'alert(1)',
        'alert("DOMXSS")'
        ]

        for indicator in indicators:
            if indicator in response:
                return True

                return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - DOM XSS",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans l'onglet 'Console'",
        "3. Testez différentes URLs:",
        f" {self.target}#<img src=x onerror=alert(1)>",
        f" {self.target}?q=<script>alert(1)</script>",
        "4. Observez si des alertes apparaissent",
        "5. Vérifiez la console pour les erreurs JavaScript"
        ],
        'tools': f"""
# Tester avec curl (ne détecte pas l'exécution)
curl {self.target}#<script>alert(1)</script>

# Utiliser un navigateur avec console ouverte
# Ouvrir: {self.target}#<img src=x onerror=alert(1)>
        """
        }