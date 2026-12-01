# modules/errh/errh_02.py
"""
WSTG-ERRH-02: Testing for Stack Traces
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

class WSTG_ERRH_02(BaseModule):
    """
    Module de test des traces de pile (stack traces)
    Détecte les fuites d'informations via les stack traces
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Stack Traces"
        self.wstg_id = "WSTG-ERRH-02"
        self.description = "Test for stack trace information leakage"

        # Patterns de stack traces
        self.stack_patterns = [
        # Java
        (r'at\s+[\w.$]+\([\w$.]+\.java:\d+\)', 'Java stack trace'),
        (r'java\.lang\.[\w.]+Exception', 'Java exception'),
        (r'Caused by:\s+\w+Exception', 'Java caused by'),

        # .NET
        (r'at\s+[\w.]+\.\w+\(\) in [A-Z]:\\.+:\w+\d+', '.NET stack trace'),
        (r'System\.[\w.]+Exception', '.NET exception'),
        (r'\[[\w.]+Exception\]', '.NET exception bracket'),

        # PHP
        (r'#\d+\s+.*?\.php\(\d+\)', 'PHP stack trace'),
        (r'PHP\s+(?:Fatal|Parse|Warning|Notice):', 'PHP error'),
        (r'Stack trace:', 'PHP stack header'),

        # Python
        (r'File\s+"([^"]+)",\s+line\s+(\d+),\s+in\s+(\w+)', 'Python stack trace'),
        (r'Traceback \(most recent call last\):', 'Python traceback header'),
        (r'^\s+raise\s+\w+Exception', 'Python raise'),

        # Ruby
        (r'from\s+[\w/]+\.rb:\d+:in\s+`[\w\']+', 'Ruby stack trace'),
        (r'[\w/]+\.rb:\d+:in\s+`[\w\']+', 'Ruby line'),

        # JavaScript (Node.js)
        (r'at\s+\w+\s+\([^)]+:\d+:\d+\)', 'Node.js stack'),
        (r'at\s+[\w$.]+ \(eval at .+\)', 'Node.js eval'),

        # Générique
        (r'(?:Fatal|Error|Exception|Stack trace):', 'Error header'),
        (r'line\s+\d+,\s+column\s+\d+', 'Line and column numbers'),
        (r'(?:Function|Method|Class):\s+[\w.$]+', 'Function/method names'),
        (r'(?:Parameter|Argument)\s+\d+:', 'Parameter information')
        ]

        # Informations sensibles dans les stacks
        self.sensitive_info_patterns = [
        # Chemins de fichiers
        (r'[A-Z]:\\[^<>\s]+', 'Windows file path'),
        (r'\/[a-zA-Z0-9_\-/]+\.\w{2,4}', 'Unix file path'),
        (r'\/var\/www\/[^<>\s]+', 'Web root path'),
        (r'\/home\/[^/]+/[^<>\s]+', 'Home directory path'),

        # Noms de base de données
        (r'(?:database|db)_name\s*=\s*[\'"]?\w+[\'"]?', 'Database name'),
        (r'(?:table|collection)_name\s*=\s*[\'"]?\w+[\'"]?', 'Table name'),

        # Identifiants (masqués)
        (r'password\s*=\s*[*]+', 'Password parameter'),
        (r'connection\s+string', 'Connection string'),

        # Versions
        (r'version\s+=\s+[\d.]+', 'Version number'),
        (r'v\d+\.\d+\.\d+', 'Version tag'),

        # Configuration
        (r'(?:DEBUG|DEVMODE)\s*=\s*true', 'Debug mode enabled'),
        (r'(?:APP_ENV|ENVIRONMENT)\s*=\s*[\'"]?(\w+)[\'"]?', 'Environment variable'),

        # SQL
        (r'SELECT\s+.*\s+FROM', 'SQL query'),
        (r'INSERT\s+INTO\s+\w+', 'SQL insert'),
        (r'UPDATE\s+\w+\s+SET', 'SQL update'),
        (r'DELETE\s+FROM\s+\w+', 'SQL delete')
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Recherche de stack traces
        """
        self.logger.info(f" Scan Stack Traces sur {self.target}")

        try:
            # 1. Provoquer des erreurs pour générer des stacks
            await self._trigger_stack_traces()

            # 2. Analyser les pages existantes
            await self._analyze_existing_pages()

            # 3. Vérifier les fichiers de log exposés
            await self._check_log_files()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Extraction d'infos des stacks
        """
        self.logger.info(f" Exploitation Stack Traces sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'stack_trace':
                # Extraire les informations sensibles de la stack
                extracted = await self._extract_sensitive_from_stack(vuln)

                if extracted:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.extracted_info = extracted
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _trigger_stack_traces(self):
        """
        Provoque des erreurs pour générer des stack traces
        """
        # Scénarios pour provoquer des stacks
        stack_scenarios = [
        {
        'name': 'Divide by zero',
        'path': '/calculator',
        'params': {'a': '10', 'b': '0'},
        'method': 'GET'
        },
        {
        'name': 'Type error',
        'path': '/api/process',
        'data': '{"value": "abc"}',
        'method': 'POST',
        'headers': {'Content-Type': 'application/json'}
        },
        {
        'name': 'Null pointer',
        'path': '/user/undefined',
        'params': {},
        'method': 'GET'
        },
        {
        'name': 'Array index out of bounds',
        'path': '/items/999999',
        'params': {},
        'method': 'GET'
        },
        {
        'name': 'File not found',
        'path': '/download/invalid-file',
        'params': {},
        'method': 'GET'
        },
        {
        'name': 'SQL error',
        'path': '/search',
        'params': {'q': "'"},
        'method': 'GET'
        }
        ]

        for scenario in stack_scenarios:
            url = urllib.parse.urljoin(self.target, scenario['path'])
            method = scenario.get('method', 'GET')
            params = scenario.get('params', {})
            data = scenario.get('data')
            headers = scenario.get('headers', {})

            try:
                if method == 'GET':
                    response, status, resp_headers = await self.http.get(url, params=params, headers=headers)
                elif method == 'POST':
                    response, status, resp_headers = await self.http.post(url, data=data or params, headers=headers)
                else:
                    continue

                # Analyser la réponse pour les stack traces
                await self._analyze_stack_trace(response, url, scenario['name'])

            except Exception as e:
                continue

    async def _analyze_stack_trace(self, response: str, url: str, scenario_name: str):
        """
        Analyse une réponse pour trouver des stack traces
        """
        found_stacks = []
        sensitive_info = []

        # Chercher les patterns de stack
        for pattern, description in self.stack_patterns:
            matches = re.findall(pattern, response, re.MULTILINE)
            if matches:
                found_stacks.append(f"{description} ({len(matches)} matches)")
                for match in matches[:3]: # Limiter
                    sensitive_info.append(match[:100])

        # Chercher les informations sensibles dans la stack
        for pattern, description in self.sensitive_info_patterns:
            matches = re.findall(pattern, response, re.IGNORECASE)
            if matches:
                sensitive_info.append(f"{description}: {matches[0][:100] if isinstance(matches[0], str) else str(matches[0])}")

        if found_stacks or sensitive_info:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-STACK-{len(self.vulnerabilities)+1}",
            name="Stack Trace Information Leakage",
            description=f"Stack trace revealed in scenario '{scenario_name}'",
            severity=Severity.HIGH,
            cvss=7.0,
            url=url,
            category='stack_trace',
            scenario=scenario_name,
            stack_types=found_stacks,
            sensitive_info=sensitive_info,
            evidence=self._extract_stack_snippet(response),
            solution=self._get_stack_solution(),
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Input_Validation_Testing/02-Testing_for_Stored_Cross_Site_Scripting",
            "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html"
            ]
            )
            self.vulnerabilities.append(vuln)

    def _extract_stack_snippet(self, response: str) -> str:
        """
        Extrait un snippet de la stack trace
        """
        lines = response.split('\n')
        stack_lines = []

        for i, line in enumerate(lines):
            if any(pattern[0] in line for pattern in self.stack_patterns):
                start = max(0, i - 2)
                end = min(len(lines), i + 5)
                stack_lines.extend(lines[start:end])
                break

        if stack_lines:
            return '\n'.join(stack_lines)[:500]

        return response[:300] + "..."

    async def _analyze_existing_pages(self):
        """
        Analyse les pages existantes pour des stack traces
        """
        pages_to_check = [
        self.target,
        urllib.parse.urljoin(self.target, '/error'),
        urllib.parse.urljoin(self.target, '/500'),
        urllib.parse.urljoin(self.target, '/debug'),
        urllib.parse.urljoin(self.target, '/test')
        ]

        for page in pages_to_check:
            try:
                response, status, headers = await self.http.get(page)

                # Analyser la page
                if any(pattern[0] in response for pattern in self.stack_patterns):
                    await self._analyze_stack_trace(response, page, 'existing_page')

            except Exception as e:
                continue

    async def _check_log_files(self):
        """
        Vérifie les fichiers de log exposés
        """
        log_files = [
        '/logs/error.log',
        '/logs/access.log',
        '/log/error.log',
        '/log/access.log',
        '/logs/application.log',
        '/log/application.log',
        '/logs/debug.log',
        '/log/debug.log',
        '/logs/stacktrace.log',
        '/log/stacktrace.log',
        '/error.log',
        '/access.log',
        '/debug.log',
        '/application.log',
        '/stacktrace.log',
        '/logs/laravel.log',
        '/storage/logs/laravel.log',
        '/logs/production.log',
        '/log/production.log'
        ]

        for log_file in log_files:
            url = urllib.parse.urljoin(self.target, log_file)

            try:
                response, status, headers = await self.http.get(url)

                if await self.looks_found(url, status, response):
                    # Vérifier si le fichier contient des stack traces
                    stack_count = 0
                    for pattern, _ in self.stack_patterns:
                        if re.search(pattern, response, re.MULTILINE):
                            stack_count += 1

                    if stack_count > 0:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-LOG-{len(self.vulnerabilities)+1}",
                        name="Exposed Log File with Stack Traces",
                        description=f"Log file {log_file} exposed and contains stack traces",
                        severity=Severity.CRITICAL,
                        cvss=8.5,
                        url=url,
                        category='exposed_log',
                        log_file=log_file,
                        evidence=f"Log file contains {stack_count} stack traces",
                        solution="Move log files outside webroot and restrict access",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _extract_sensitive_from_stack(self, vuln: Vulnerability) -> Optional[Dict]:
        """
        Extrait les informations sensibles d'une stack trace
        """
        extracted = {}

        # Tenter de récupérer la stack complète
        try:
            response, status, headers = await self.http.get(vuln.url)

            # Extraire les chemins de fichiers
            paths = re.findall(r'[A-Z]:\\[^<>\s]+|\/[a-zA-Z0-9_\-/]+\.\w{2,4}', response)
            if paths:
                extracted['paths'] = list(set(paths))[:5]

            # Extraire les versions
            versions = re.findall(r'v\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+', response)
            if versions:
                extracted['versions'] = list(set(versions))[:5]

            # Extraire les noms de classes/méthodes
            classes = re.findall(r'at\s+([\w.$]+)\(', response)
            if classes:
                extracted['classes'] = list(set(classes))[:5]

            # Extraire les numéros de ligne
            lines = re.findall(r':(\d+)\)', response)
            if lines:
                extracted['lines'] = list(set(lines))[:5]

        except Exception as e:
            pass

        return extracted if extracted else None

    def _get_stack_solution(self) -> str:
        """
        Retourne la solution pour les stack traces
        """
        return """
        Pour corriger les fuites de stack traces:

        1. Désactiver l'affichage des erreurs en production:
        - PHP: display_errors = Off, log_errors = On
        - ASP.NET: customErrors mode="On"
        - Java: configurer log4j pour ne pas afficher les stacks
        - Python: DEBUG = False, utiliser logging

        2. Utiliser des pages d'erreur personnalisées:
        - Configurer le serveur web pour afficher des pages génériques
        - Ne jamais montrer les détails techniques aux utilisateurs

        3. Journaliser en interne:
        - Enregistrer les stack traces dans des fichiers de log
        - Protéger ces fichiers (hors webroot, authentification)

        4. Framework configuration:
        - Laravel: APP_DEBUG=false
        - Django: DEBUG=False
        - Rails: config.consider_all_requests_local = false

        5. Tests:
        - Vérifier qu'aucune stack trace n'apparaît en production
        - Tester tous les types d'erreurs possibles

        6. Sécurité:
        - Les stack traces révèlent la structure de l'application
        - Elles aident les attaquants à trouver des vulnérabilités
        - Toujours les masquer en production
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Provoquez des erreurs qui pourraient générer des stack traces:",
        " - Accédez à des URLs inexistantes",
        " - Envoyez des données invalides",
        " - Utilisez des paramètres de type incorrect",
        "2. Examinez la réponse pour des patterns de stack trace:",
        " - 'at com.example.Class.method(Class.java:123)'",
        " - 'File \"/app/file.py\", line 45, in function'",
        " - 'Stack trace:'",
        "3. Vérifiez les fichiers de log accessibles",
        "4. Notez toutes les informations révélées"
        ],
        'tools': f"""
        # Provoquer une erreur
        curl '{self.target}?id=abc'

        # Tester des chemins de log
        for log in error.log debug.log application.log stacktrace.log; do
        curl -I {self.target}/logs/$log
        done

        # Chercher des stack traces
        curl {self.target} | grep -E 'at |Stack trace|File "|line [0-9]+'

        # Tester avec des paramètres invalides
        curl -X POST -H "Content-Type: application/json" -d '{{"invalid":}}' {self.target}/api
        """
        }
