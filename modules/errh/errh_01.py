# modules/errh/errh_01.py
"""
WSTG-ERRH-01: Testing for Improper Error Handling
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

class WSTG_ERRH_01(BaseModule):
    """
    Module de test de la gestion d'erreurs inappropriée
    Détecte les fuites d'informations via les messages d'erreur
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Improper Error Handling"
        self.wstg_id = "WSTG-ERRH-01"
        self.description = "Test for information leakage through error messages"

        # Scénarios pour provoquer des erreurs
        self.error_scenarios = [
        {
        'name': 'Invalid parameter type',
        'path': '/',
        'params': {'id': 'abc'}, # Attend un entier
        'method': 'GET'
        },
        {
        'name': 'Missing parameter',
        'path': '/',
        'params': {}, # Paramètre requis manquant
        'method': 'GET'
        },
        {
        'name': 'SQL injection attempt',
        'path': '/',
        'params': {'id': "' OR '1'='1' --"},
        'method': 'GET'
        },
        {
        'name': 'XSS attempt',
        'path': '/',
        'params': {'q': '<script>alert(1)</script>'},
        'method': 'GET'
        },
        {
        'name': 'Path traversal',
        'path': '/../../../../etc/passwd',
        'params': {},
        'method': 'GET'
        },
        {
        'name': 'Invalid JSON',
        'path': '/api/data',
        'data': '{"invalid":}',
        'method': 'POST',
        'headers': {'Content-Type': 'application/json'}
        },
        {
        'name': 'Invalid XML',
        'path': '/api/xml',
        'data': '<invalid>',
        'method': 'POST',
        'headers': {'Content-Type': 'application/xml'}
        },
        {
        'name': 'Buffer overflow attempt',
        'path': '/',
        'params': {'data': 'A' * 10000},
        'method': 'GET'
        },
        {
        'name': 'Invalid HTTP method',
        'path': '/',
        'method': 'INVALID'
        },
        {
        'name': 'Too many parameters',
        'path': '/',
        'params': {f'p{i}': 'x' for i in range(100)},
        'method': 'GET'
        },
        {
        'name': 'Very long parameter name',
        'path': '/',
        'params': {'A' * 1000: 'value'},
        'method': 'GET'
        },
        {
        'name': 'Unicode injection',
        'path': '/',
        'params': {'q': '你好世界'},
        'method': 'GET'
        }
        ]

        # Signatures d'erreurs sensibles
        self.sensitive_error_patterns = [
        # Backend technologies
        (r'PHP(?: Warning| Error| Notice| Fatal error)', 'PHP error'),
        (r'Stack trace:', 'Stack trace'),
        (r'#\d+ .*?\.php\(\d+\)', 'PHP stack trace'),
        (r'Warning:.*?on line \d+', 'Warning with line number'),
        (r'Fatal error:.*?in .*? on line \d+', 'Fatal error with path'),

        # SQL errors
        (r'SQL syntax.*?MySQL', 'MySQL error'),
        (r'Warning: mysql_', 'MySQL warning'),
        (r'Microsoft OLE DB.*?SQL Server', 'MSSQL error'),
        (r'ORA-\d{5}', 'Oracle error'),
        (r'PostgreSQL.*?ERROR', 'PostgreSQL error'),
        (r'SQLite.*?error', 'SQLite error'),
        (r'unclosed quotation mark', 'SQL syntax error'),

        # Path disclosures
        (r'[A-Z]:\\[^<>\s]+', 'Windows path'),
        (r'\/[a-zA-Z0-9_\-]+\/[a-zA-Z0-9_\-]+\.\w{2,4}', 'Unix path'),
        (r'\/var\/www\/[^<>\s]+', 'Web root path'),

        # Server info
        (r'Apache.*?at.*?line \d+', 'Apache error'),
        (r'nginx.*?failed', 'nginx error'),
        (r'IIS \d+\.\d+', 'IIS version'),

        # Framework errors
        (r'Laravel.*?<[^>]+>', 'Laravel error'),
        (r'Symfony.*?<[^>]+>', 'Symfony error'),
        (r'Django.*?Error', 'Django error'),
        (r'Rails.*?Error', 'Ruby on Rails error'),
        (r'ASP\.NET.*?Error', 'ASP.NET error'),

        # Generic sensitive info
        (r'root:x:\d+:\d+:', 'Password file'),
        (r'\/etc\/passwd', 'System file reference'),
        (r'c:\\\\windows\\\\win\.ini', 'Windows file reference'),
        (r'DB_PASSWORD|DB_USER|API_KEY', 'Configuration variable'),
        (r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', 'IP address'),
        (r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', 'Email address')
        ]

        # Codes HTTP qui peuvent révéler des erreurs
        self.error_status_codes = [500, 501, 502, 503, 504, 505, 400, 404, 405, 406, 413]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Provoque et analyse les erreurs
        """
        self.logger.info(f" Scan Error Handling sur {self.target}")

        import asyncio
        try:
            # Tous les scénarios ET les codes d'état en parallèle
            await asyncio.gather(
                *[self._test_error_scenario(s) for s in self.error_scenarios],
                self._analyze_status_codes(),
                return_exceptions=True
            )

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Extraction d'infos via erreurs
        """
        self.logger.info(f" Exploitation Error Handling sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'error_leak':
                # Tenter d'extraire plus d'informations
                extracted = await self._extract_more_info(vuln)

                if extracted:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.extra_info = extracted
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _test_error_scenario(self, scenario: Dict):
        """
        Teste un scénario d'erreur spécifique
        """
        url = urllib.parse.urljoin(self.target, scenario['path'])
        method = scenario.get('method', 'GET')
        params = scenario.get('params', {})
        data = scenario.get('data')
        headers = scenario.get('headers', {})

        import asyncio
        try:
            if method == 'GET':
                response, status, headers = await asyncio.wait_for(
                    self.http.get(url, params=params, headers=headers), timeout=6)
            elif method == 'POST':
                response, status, headers = await asyncio.wait_for(
                    self.http.post(url, data=data or params, headers=headers), timeout=6)
            elif method == 'INVALID':
                response, status, headers = await asyncio.wait_for(
                    self.http.request('INVALID', url, headers=headers), timeout=6)
            else:
                return

            await self._analyze_error_response(response, status, scenario, url)

        except Exception as e:
            self.logger.debug(f"Erreur test scénario {scenario['name']}: {e}")

    async def _analyze_error_response(self, response: str, status: int, scenario: Dict, url: str):
        """
        Analyse une réponse d'erreur
        """
        leaks = []

        # Vérifier les patterns sensibles
        for pattern, description in self.sensitive_error_patterns:
            if re.search(pattern, response, re.IGNORECASE):
                leaks.append(description)

        # Vérifier la longueur de la réponse (trop d'infos)
        if len(response) > 1000 and status >= 400:
            leaks.append(f"Verbose error ({len(response)} chars)")

        if leaks:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-LEAK-{len(self.vulnerabilities)+1}",
                name="Information Leakage via Error Messages",
                description=f"Error in scenario '{scenario['name']}' reveals sensitive information",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=url,
                category='error_leak',
                evidence=self._extract_error_snippet(response, leaks),
                solution=self._get_error_solution(),
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html"
                ]
            )
            self.vulnerabilities.append(vuln)

    def _extract_error_snippet(self, response: str, leaks: List[str]) -> str:
        """
        Extrait un extrait pertinent de l'erreur
        """
        for leak in leaks:
            lines = response.split('\n')
            for line in lines:
                if leak.lower() in line.lower():
                    return line.strip()[:200]

        return response[:300] + "..."

    async def _analyze_status_codes(self):
        """
        Analyse les codes d'état HTTP pour les fuites
        """
        import asyncio

        async def check_status(status):
            if status == 404:
                url = urllib.parse.urljoin(self.target, f"/nonexistent-page-{status}")
            elif status == 405:
                url = self.target
            else:
                url = f"{self.target}/error-{status}"

            try:
                if status in [404, 400]:
                    response, resp_status, headers = await asyncio.wait_for(
                        self.http.get(url), timeout=5)
                elif status == 405:
                    response, resp_status, headers = await asyncio.wait_for(
                        self.http.request('INVALID', self.target), timeout=5)
                else:
                    response, resp_status, headers = await asyncio.wait_for(
                        self.http.get(url), timeout=5)

                if resp_status == status:
                    if len(response) > 500 or 'stack' in response.lower() or 'trace' in response.lower():
                        vuln = Vulnerability(
                            id=f"{self.wstg_id}-STATUS-{len(self.vulnerabilities)+1}",
                            name=f"Verbose {status} Error Page",
                            description=f"HTTP {status} error page reveals too much information",
                            severity=Severity.LOW,
                            cvss=3.0,
                            url=url,
                            category='error_page',
                            evidence=f"Error page length: {len(response)} chars",
                            solution="Customize error pages to hide sensitive information",
                            references=[]
                        )
                        self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(*[check_status(s) for s in self.error_status_codes],
                              return_exceptions=True)

    async def _extract_more_info(self, vuln: Vulnerability) -> Optional[Dict]:
        """
        Tente d'extraire plus d'informations via erreurs
        """
        if 'SQL' in str(vuln.leaks):
            # Tenter d'extraire structure DB
            sql_payloads = [
            "' UNION SELECT 1,2,3--",
            "' AND 1=1--",
            "' ORDER BY 1--"
            ]

            for payload in sql_payloads:
                url = f"{self.target}?id={urllib.parse.quote(payload)}"
                response, status, headers = await self.http.get(url)

                if 'column' in response.lower() or 'union' in response.lower():
                    return {'sql_structure': response[:200]}

                elif 'path' in str(vuln.leaks).lower():
                    # Tenter de lire des fichiers
                    path_payloads = [
                    '../../../../etc/passwd',
                    '..\\..\\..\\windows\\win.ini',
                    'php://filter/convert.base64-encode/resource=index.php'
                    ]

                    for payload in path_payloads:
                        url = f"{self.target}?file={urllib.parse.quote(payload)}"
                        response, status, headers = await self.http.get(url)

                        if 'root:x:' in response or '[fonts]' in response:
                            return {'file_content': response[:200]}

                            return None

    def _get_error_solution(self) -> str:
        """
        Retourne la solution pour la gestion d'erreurs
        """
        return """
        Pour corriger la gestion d'erreurs:

        1. Utiliser des pages d'erreur personnalisées:
        - Configurer le serveur pour afficher des pages génériques
        - Ne pas révéler de détails techniques

        2. Journaliser les erreurs en interne:
        - Enregistrer les erreurs dans des fichiers de log
        - Ne pas afficher les erreurs aux utilisateurs

        3. Désactiver l'affichage des erreurs en production:
        - PHP: display_errors = Off
        - ASP.NET: customErrors mode="On"
        - Django: DEBUG = False

        4. Messages d'erreur génériques:
        - "Une erreur est survenue" au lieu de détails techniques
        - Codes d'erreur sans informations sensibles

        5. Validation des entrées:
        - Valider et filtrer toutes les entrées
        - Éviter de propager des erreurs internes

        6. Tests:
        - Tester tous les scénarios d'erreur possibles
        - Vérifier qu'aucune information sensible ne fuit
        """
    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Provoquez différentes erreurs:",
        " - URL inexistante: /page-qui-nexiste-pas",
        " - Paramètres invalides: ?id=abc (attend un nombre)",
        " - Requêtes mal formées",
        "2. Observez les messages d'erreur",
        "3. Cherchez des informations sensibles:",
        " - Chemins de fichiers",
        " - Versions de logiciels",
        " - Requêtes SQL",
        " - Piles d'appels",
        "4. Vérifiez les codes HTTP retournés"
        ],
        'tools': f"""
        # Test d'URL inexistante
        curl -I {self.target}/nonexistent

        # Test paramètre invalide
        curl '{self.target}?id=abc'

        # Test injection SQL
        curl '{self.target}?id=%27%20OR%20%271%27%3D%271%27'

        # Test path traversal
        curl '{self.target}?file=../../../../etc/passwd'

        # Test JSON invalide
        curl -X POST -H "Content-Type: application/json" -d '{{"invalid":}}' {self.target}/api/data

        # Vérifier les codes HTTP
        curl -I {self.target}/nonexistent | head -1
        """
        }