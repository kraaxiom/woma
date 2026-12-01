# modules/conf/conf_02.py
"""
WSTG-CONF-02: Test Application Platform Configuration
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import asyncio
import re
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_02(BaseModule):
    """
    Module de test de la configuration de la plateforme applicative
    Vérifie les paramètres serveur, permissions, debugging, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Application Platform Configuration"
        self.wstg_id = "WSTG-CONF-02"
        self.description = "Test application platform configuration settings"

        # Pages d'information sensibles
        self.info_pages = [
        '/phpinfo.php',
        '/info.php',
        '/phpinfo',
        '/info',
        '/server-info',
        '/server-status',
        '/status',
        '/test.php',
        '/test',
        '/.php',
        '/.asp',
        '/.aspx',
        '/.jsp',
        '/.do'
        ]

        # Extensions de fichiers de configuration
        self.config_files = [
        '/web.config',
        '/.htaccess',
        '/.htpasswd',
        '/httpd.conf',
        '/nginx.conf',
        '/.env',
        '/config.php',
        '/configuration.php',
        '/settings.py',
        '/settings.json',
        '/application.properties',
        '/bootstrap.yml',
        '/appsettings.json',
        '/database.yml'
        ]

        # Modes debug
        self.debug_indicators = [
        'debug',
        'development',
        'dev mode',
        'stack trace',
        'error_reporting',
        'display_errors',
        'exception thrown',
        'debug mode',
        'whoops',
        'syntax error',
        'parse error'
        ]

        # En-têtes de version
        self.version_headers = [
        'X-Powered-By',
        'X-AspNet-Version',
        'X-AspNetMvc-Version',
        'X-Drupal-Cache',
        'X-Generator',
        'X-Varnish',
        'X-Cache',
        'Server'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la configuration plateforme
        """
        self.logger.info(f" Scan Platform Configuration sur {self.target}")

        try:
            import asyncio as _asyncio
            await _asyncio.gather(
                self._check_info_pages(),
                self._check_config_files(),
                self._detect_debug_mode(),
                self._analyze_version_headers(),
                self._check_misconfigurations(),
                return_exceptions=True
            )
            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Exploitation des mauvaises configurations
        """
        self.logger.info(f" Exploitation Platform Configuration sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'debug_mode':
                # Tenter d'obtenir des informations via le mode debug
                info = await self._extract_debug_info(vuln)

                if info:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.debug_info = info
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _check_info_pages(self):
        """
        Vérifie la présence de pages d'information système
        """
        async def check_page(page):
            test_url = urllib.parse.urljoin(self.target, page)
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if await self.looks_found(test_url, status, response):
                    sensitive_info = self._analyze_info_page(response, page)
                    severity = Severity.HIGH if 'phpinfo' in page else Severity.MEDIUM
                    cvss = 7.0 if 'phpinfo' in page else 5.0
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-INFO-{len(self.vulnerabilities)+1}",
                    name="System Information Page Exposed",
                    description=f"Sensitive information page exposed: {page}",
                    severity=severity,
                    cvss=cvss,
                    url=test_url,
                    category='info_page',
                    evidence=f"Page {page} accessible. {sensitive_info}",
                    solution=self._get_info_page_solution(page),
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(*[check_page(p) for p in self.info_pages], return_exceptions=True)

    def _analyze_info_page(self, content: str, page: str) -> str:
        """
        Analyse le contenu d'une page d'information
        """
        if 'phpinfo' in page:
            # Chercher des informations sensibles
            sensitive = []
            patterns = [
            ('PHP Version', r'<h1 class="p">PHP Version ([^<]+)</h1>'),
            ('Loaded Modules', r'<td class="e">(?:loaded_modules|apache2handler)</td>'),
            ('Configuration', r'<td class="e">(?:Configuration File|Loaded Configuration File)</td>'),
            ('Environment', r'ENV</a>'),
            ('Variables', r'Variable</th>')
            ]

            for name, pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    sensitive.append(name)

                    if sensitive:
                        return f"Contains: {', '.join(sensitive)}"
                        return "Contains PHP configuration information"

                        return "System information page"

    async def _check_config_files(self):
        """
        Recherche les fichiers de configuration exposés
        """
        async def check_file(config_file):
            test_url = urllib.parse.urljoin(self.target, config_file)
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if status == 200:
                    if '.env' in config_file:
                        severity = Severity.CRITICAL
                        cvss = 9.0
                        description = "Environment file exposed - possible credentials"
                    elif 'config' in config_file:
                        severity = Severity.HIGH
                        cvss = 7.0
                        description = f"Configuration file exposed: {config_file}"
                    else:
                        severity = Severity.HIGH
                        cvss = 7.0
                        description = f"Configuration file exposed: {config_file}"
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-CONF-{len(self.vulnerabilities)+1}",
                    name="Configuration File Exposed",
                    description=description,
                    severity=severity,
                    cvss=cvss,
                    url=test_url,
                    category='config_file',
                    evidence=f"File {config_file} accessible (size: {len(response)} bytes)",
                    solution="Move configuration files outside webroot",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(*[check_file(f) for f in self.config_files], return_exceptions=True)

    async def _detect_debug_mode(self):
        """
        Détecte si l'application est en mode debug
        """
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(self.target), timeout=5)

            # Vérifier les indicateurs de debug dans la réponse
            debug_found = []
            for indicator in self.debug_indicators:
                if indicator.lower() in response.lower():
                    debug_found.append(indicator)

            if debug_found:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-DEBUG-{len(self.vulnerabilities)+1}",
                name="Debug Mode Enabled",
                description=f"Application appears to be running in debug/development mode",
                severity=Severity.HIGH,
                cvss=6.5,
                url=self.target,
                category='debug_mode',
                evidence=f"Debug indicators found: {', '.join(debug_found[:5])}",
                solution="Disable debug mode in production",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur détection debug: {e}")

    async def _analyze_version_headers(self):
        """
        Analyse les en-têtes qui divulguent des versions
        """
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(self.target), timeout=5)

            version_info = []
            for header in self.version_headers:
                if header.lower() in headers:
                    version_info.append(f"{header}: {headers[header.lower()]}")

            if version_info:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-VER-{len(self.vulnerabilities)+1}",
                name="Version Information Disclosure",
                description=f"Server version information disclosed in headers",
                severity=Severity.LOW,
                cvss=2.0,
                url=self.target,
                category='version_disclosure',
                evidence='\n'.join(version_info[:5]),
                solution="Remove or obfuscate version headers",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur analyse headers: {e}")

    async def _check_misconfigurations(self):
        """
        Vérifie les erreurs de configuration courantes
        """
        # Test directory listing
        test_dirs = ['/images/', '/css/', '/js/', '/uploads/', '/assets/']

        async def check_dir(directory):
            test_url = urllib.parse.urljoin(self.target, directory)
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if 'Index of' in response or 'Parent Directory' in response:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-DIR-{len(self.vulnerabilities)+1}",
                    name="Directory Listing Enabled",
                    description=f"Directory listing enabled for {directory}",
                    severity=Severity.MEDIUM,
                    cvss=4.0,
                    url=test_url,
                    category='directory_listing',
                    evidence=f"Directory {directory} shows file listing",
                    solution="Disable directory listing in server configuration",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(*[check_dir(d) for d in test_dirs], return_exceptions=True)

        # Test HTTP methods
        dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']

        async def check_method(method):
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.request(method, self.target), timeout=5)
                if status != 405:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-METH-{len(self.vulnerabilities)+1}",
                    name="Dangerous HTTP Method Enabled",
                    description=f"HTTP method {method} is enabled",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='dangerous_method',
                    evidence=f"Method {method} returned status {status}",
                    solution="Disable unnecessary HTTP methods",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(*[check_method(m) for m in dangerous_methods], return_exceptions=True)

    async def _extract_debug_info(self, vuln: Vulnerability) -> Optional[str]:
        """
        Extrait des informations via le mode debug
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher des stack traces
            stack_pattern = r'(#\d+\s+.*?\.php[^<\n]*)'
            stacks = re.findall(stack_pattern, response, re.MULTILINE)

            if stacks:
                return '\n'.join(stacks[:5])

                # Chercher des chemins de fichiers
                path_pattern = r'[/\\][a-zA-Z0-9_\-\\/]+\.(php|asp|aspx|jsp|py|rb)'
                paths = re.findall(path_pattern, response)

                if paths:
                    return f"File paths found: {', '.join(paths[:10])}"

        except Exception as e:
            pass

        return None

    def _get_info_page_solution(self, page: str) -> str:
        """
        Retourne la solution pour une page d'information
        """
        if 'phpinfo' in page:
            return """
            Supprimer ou restreindre l'accès à phpinfo.php:
            1. Supprimer le fichier en production
            2. Ou protéger par mot de passe
            3. Restreindre par IP
            4. Ne jamais exposer phpinfo() sur Internet
            """
        else:
            return """
            Restreindre l'accès aux pages d'information:
            1. Supprimer les fichiers de test en production
            2. Protéger par authentification
            3. Désactiver l'affichage des erreurs
            4. Configurer le serveur pour retourner 404
            """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Vérifiez les pages d'information:",
        f" curl -I {self.target}/phpinfo.php",
        f" curl -I {self.target}/.env",
        "2. Testez les paramètres de debug:",
        f" curl '{self.target}?debug=true'",
        "3. Vérifiez les en-têtes:",
        f" curl -I {self.target}",
        "4. Testez les méthodes HTTP dangereuses:",
        f" curl -X PUT {self.target}/test.txt -d 'test'"
        ],
        'tools': f"""
        # Vérification des pages d'info
        curl -I {self.target}/phpinfo.php
        curl -I {self.target}/info.php
        curl -I {self.target}/.env

        # Test mode debug
        curl '{self.target}?debug=true'
        curl '{self.target}?display_errors=1'

        # En-têtes
        curl -I {self.target}

        # Méthodes HTTP
        curl -X OPTIONS {self.target}
        curl -X TRACE {self.target}
        curl -X PUT {self.target}/test.txt -d 'test'
        """
        }