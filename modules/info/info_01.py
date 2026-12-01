# modules/info/info_01.py
"""
WSTG-INFO-01: Conduct Search Engine Discovery Reconnaissance for Information Leakage
OWASP Web Security Testing Guide v4.2
Version: Production 1.0 - Version complète avec analyse de contenu
"""

import re
import json
import xml.etree.ElementTree as ET
from typing import List, Dict, Optional, Tuple, Any
import urllib.parse
from urllib.parse import urlparse
from datetime import datetime

from modules.base import BaseModule, Vulnerability, Severity
from core.exceptions import ModuleExecutionError

class WSTG_INFO_01(BaseModule):
    """
    Module de reconnaissance via moteurs de recherche
    Version avec détection des fichiers textes, XML, JSON et analyse de contenu
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Search Engine Discovery"
        self.wstg_id = "WSTG-INFO-01"
        self.description = "Discover sensitive information exposed via search engines"

        # [TOUS LES ATTRIBUTS DE LA CLASSE RESTENT IDENTIQUES]
        # (copiez tous les attributs de votre version précédente ici)

        # Liste des fichiers sensibles à vérifier
        self.sensitive_files = [
        # Fichiers de configuration
        '.env', '.env.local', '.env.production', '.env.development',
        '.git/config', '.gitignore', '.gitattributes',
        '.htaccess', '.htpasswd', '.htgroups',
        'wp-config.php', 'config.php', 'settings.py', 'app.config',
        'database.yml', 'database.json', 'secrets.yml',
        'composer.json', 'composer.lock', 'package.json', 'package-lock.json',
        'Gemfile', 'Gemfile.lock', 'requirements.txt', 'Pipfile',
        'yarn.lock', 'bower.json', 'Makefile', 'Dockerfile',

        # Fichiers de logs et backup
        'error.log', 'access.log', 'debug.log', 'app.log',
        'backup.sql', 'dump.sql', 'database.sql',
        'backup.zip', 'backup.tar.gz', 'backup.7z',
        '*.bak', '*.old', '*.swp', '*.swo', '*.tmp',

        # Fichiers sensibles
        'robots.txt', 'sitemap.xml', 'sitemap_index.xml',
        'crossdomain.xml', 'clientaccesspolicy.xml',
        'security.txt', 'humans.txt', 'ads.txt',
        'CHANGELOG.txt', 'INSTALL.txt', 'README.md', 'LICENSE.txt',
        'VERSION', 'RELEASE', 'CHANGES',

        # Fichiers d'API et documentation
        'swagger.json', 'swagger.yaml', 'openapi.json', 'openapi.yaml',
        'api-docs', 'docs', 'apidoc', 'redoc',

        # Fichiers PHP
        'phpinfo.php', 'test.php', 'info.php', 'php.ini',

        # Fichiers système
        '.bashrc', '.bash_history', '.profile', '.zshrc',
        'id_rsa', 'id_rsa.pub', 'authorized_keys'
        ]

        # Fichiers TXT additionnels
        self.txt_files = [
        'README.txt', 'INSTALL.txt', 'CHANGELOG.txt', 'LICENSE.txt',
        'TODO.txt', 'NOTES.txt', 'CHANGES.txt', 'UPGRADE.txt',
        'SECURITY.txt', 'RELEASE.txt', 'VERSION.txt', 'CREDITS.txt',
        'AUTHORS.txt', 'CONTRIBUTORS.txt', 'COPYING.txt', 'GPL.txt',
        'MIT-LICENSE.txt', 'BSD-LICENSE.txt', 'APACHE-LICENSE.txt',
        'config.txt', 'settings.txt', 'database.txt', 'secrets.txt',
        'passwords.txt', 'credentials.txt', 'api_keys.txt', 'tokens.txt',
        'error_log.txt', 'access_log.txt', 'debug_log.txt', 'app_log.txt',
        'backup.txt', 'dump.txt', 'export.txt', 'data.txt',
        'users.txt', 'passwd.txt', 'admin.txt', 'staff.txt',
        'emails.txt', 'contacts.txt', 'addresses.txt', 'phone.txt'
        ]

        # Fichiers XML
        self.xml_files = [
        'sitemap.xml', 'sitemap_index.xml', 'site.xml', 'pages.xml',
        'config.xml', 'settings.xml', 'database.xml', 'app.xml',
        'web.xml', 'application.xml', 'context.xml', 'server.xml',
        'users.xml', 'roles.xml', 'permissions.xml', 'security.xml',
        'data.xml', 'export.xml', 'backup.xml', 'dump.xml',
        'products.xml', 'catalog.xml', 'inventory.xml', 'orders.xml',
        'customers.xml', 'transactions.xml', 'payments.xml', 'invoices.xml',
        'rss.xml', 'feed.xml', 'atom.xml', 'rdf.xml',
        'wsdl.xml', 'soap.xml', 'api.xml', 'service.xml',
        'pom.xml', 'build.xml', 'project.xml', 'module.xml'
        ]

        # Fichiers JSON
        self.json_files = [
        'package.json', 'composer.json', 'bower.json', 'manifest.json',
        'config.json', 'settings.json', 'database.json', 'app.json',
        'secrets.json', 'credentials.json', 'keys.json', 'tokens.json',
        'users.json', 'accounts.json', 'profiles.json', 'data.json',
        'backup.json', 'dump.json', 'export.json', 'import.json',
        'swagger.json', 'openapi.json', 'api.json', 'schema.json'
        ]

        # Chemins sensibles
        self.sensitive_paths = [
        '/admin', '/administrator', '/wp-admin', '/dashboard',
        '/backup', '/backups', '/old', '/config', '/configuration',
        '/dev', '/development', '/staging', '/test', '/tests',
        '/uploads', '/files', '/downloads', '/storage', '/media',
        '/api', '/rest', '/graphql', '/soap', '/xmlrpc.php',
        '/logs', '/log', '/tmp', '/temp', '/cache',
        '/private', '/internal', '/secure', '/secret', '/hidden',
        '/phpmyadmin', '/pma', '/mysql', '/webmail', '/mail',
        '/jenkins', '/jira', '/confluence', '/gitlab', '/git'
        ]

        # Patterns de vulnérabilités
        self.vulnerability_patterns = {
        'api_key': {
        'patterns': [
        r'api[_-]?key[\s]*[:=][\s]*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
        r'API_KEY\s*=\s*["\']([a-zA-Z0-9_\-]{20,})["\']',
        r'AIza[0-9A-Za-z\-_]{35}',
        r'sk_live_[0-9a-zA-Z]{24}',
        ],
        'severity': 'CRITICAL',
        'cvss': 9.0,
        'description': 'Clé API exposée dans le fichier',
        'remediation': 'Révoguer immédiatement la clé et la régénérer.'
        },
        'password': {
        'patterns': [
        r'password[\s]*[:=][\s]*["\']([^"\'\s]{8,})["\']',
        r'passwd[\s]*[:=][\s]*["\']([^"\'\s]{8,})["\']',
        r'DB_PASSWORD\s*=\s*["\']([^"\']+)["\']',
        ],
        'severity': 'CRITICAL',
        'cvss': 8.5,
        'description': 'Mot de passe exposé en clair',
        'remediation': 'Changer immédiatement le mot de passe.'
        },
        'email': {
        'patterns': [
        r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
        ],
        'severity': 'LOW',
        'cvss': 2.0,
        'description': 'Adresse email exposée',
        'remediation': 'Obfusquer les emails ou utiliser des formulaires de contact.'
        }
        }

        # Résultats de scan
        self.scan_results = {
        'total_checked': 0,
        'accessible': 0,
        'forbidden': 0,
        'not_found': 0,
        'errors': 0,
        'files_found': [],
        'content_analysis': []
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Recherche d'informations via analyse locale
        """
        self.logger.info(f" Scan Search Engine Discovery sur {self.target}")

        try:
            domain = self._extract_domain(self.target)
            self.logger.info(f" Domaine cible: {domain}")

            import asyncio
            # Rechercher les fichiers sensibles en parallèle (max 20 pour performance)
            all_files = self.sensitive_files + self.txt_files + self.xml_files + self.json_files
            priority_files = all_files[:20]

            self.logger.info(f" Recherche de {len(priority_files)} fichiers...")

            tasks = [self._check_file(domain, f) for f in priority_files]
            await asyncio.gather(*tasks, return_exceptions=True)

            # Vérifier les chemins sensibles
            await self._check_sensitive_paths(domain)

            # Analyser la page d'accueil
            await self._analyze_homepage()

            # Générer le rapport
            self._generate_summary_report()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Validation des vulnérabilités trouvées
        """
        self.logger.info(f" Exploitation Search Engine Discovery sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if hasattr(vuln, 'url_found') and vuln.url_found:
                try:
                    response, status, headers = await self.http.get(vuln.url_found)

                    if status == 200:
                        vuln.confirmed = True
                        vuln.severity = Severity.MEDIUM
                        vuln.cvss = 5.0
                        vuln.status_code = status
                        vuln.manual_check = self._get_manual_verification(vuln)
                        confirmed.append(vuln)
                        self.logger.info(f" Vulnérabilité confirmée: {vuln.name}")

                except Exception as e:
                    self.logger.debug(f"Erreur accès {vuln.url_found}: {e}")

                    return confirmed

    async def _check_file(self, domain: str, filename: str):
        """Vérifie un fichier spécifique"""
        test_url = f"http://{domain}/{filename}"
        self.scan_results['total_checked'] += 1

        try:
            response, status, headers = await self.http.get(test_url, allow_redirects=False)

            if status == 200:
                self.scan_results['accessible'] += 1
                self.scan_results['files_found'].append({
                'url': test_url,
                'filename': filename,
                'size': len(response)
                })

                # Analyser le contenu
                await self._analyze_content(test_url, filename, response, headers)
                self.logger.info(f" Fichier trouvé: {filename}")

            elif status in [401, 403]:
                self.scan_results['forbidden'] += 1
                self.logger.debug(f" Fichier protégé: {filename}")

        except Exception:
                pass
        else:
            self.scan_results['not_found'] += 1

# WOMA_FIXED:         except Exception as e:
            self.logger.debug(f"Erreur vérification {filename}: {e}")
            self.scan_results['errors'] += 1

    async def _analyze_content(self, url: str, filename: str, content: str, headers: Dict):
        """Analyse le contenu du fichier"""

        content_preview = content[:5000]

        # Détecter les vulnérabilités
        for vuln_name, vuln_info in self.vulnerability_patterns.items():
            for pattern in vuln_info['patterns']:
                matches = re.findall(pattern, content_preview, re.IGNORECASE)
                if matches:
                    severity_map = {
                    'CRITICAL': Severity.CRITICAL,
                    'HIGH': Severity.HIGH,
                    'MEDIUM': Severity.MEDIUM,
                    'LOW': Severity.LOW
                    }

                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name=f"{vuln_name.upper()} Found in {filename}",
                    description=f"{vuln_info['description']} dans {filename}",
                    severity=severity_map.get(vuln_info['severity'], Severity.MEDIUM),
                    cvss=float(vuln_info['cvss']),
                    url=url,
                    url_found=url,
                    category="data_exposure",
                    evidence=f"{vuln_name}: {', '.join(str(m) for m in matches[:3])}",
                    solution=vuln_info['remediation'],
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    self.logger.info(f" {vuln_info['severity']}: {vuln_name} trouvé")

    async def _check_sensitive_paths(self, domain: str):
        """Vérifie les chemins sensibles en parallèle"""
        import asyncio

        async def check_path(path):
            test_url = f"http://{domain}{path}"
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url, allow_redirects=False), timeout=5
                )
                if await self.looks_found(test_url, status, response):
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-PATH-{len(self.vulnerabilities)+1}",
                        name=f"Accessible Path: {path}",
                        description=f"Le chemin '{path}' est accessible publiquement",
                        severity=Severity.MEDIUM,
                        cvss=4.0,
                        url=test_url,
                        url_found=test_url,
                        category="directory_exposure",
                        evidence=f"HTTP {status} - Page accessible",
                        solution=self._get_path_solution(path),
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    self.logger.info(f" Chemin accessible: {path}")
            except Exception:
                pass

        await asyncio.gather(*[check_path(p) for p in self.sensitive_paths[:10]],
                              return_exceptions=True)

    async def _analyze_homepage(self):
        """Analyse la page d'accueil"""
        try:
            response, status, headers = await self.http.get(self.target)

            # Analyser les en-têtes
            sensitive_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
            for header in sensitive_headers:
                if header in headers:
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-HEADER-{len(self.vulnerabilities)+1}",
                        name=f"Information Disclosure: {header}",
                        description=f"{header}: {headers[header]}",
                        severity=Severity.LOW,
                        cvss=2.0,
                        url=self.target,
                        category="header_exposure",
                        evidence=f"{header}: {headers[header]}",
                        solution="Configurer le serveur pour masquer ces informations",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

            # Chercher les emails
            emails = re.findall(self.vulnerability_patterns['email']['patterns'][0], response)
            if emails:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-EMAIL-{len(self.vulnerabilities)+1}",
                    name="Email Addresses Exposed",
                    description="Adresses email trouvées dans le contenu HTML",
                    severity=Severity.LOW,
                    cvss=2.0,
                    url=self.target,
                    category="email_exposure",
                    evidence=", ".join(set(emails[:5])),
                    solution="Obfusquer les adresses email",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur analyse page d'accueil: {e}")

    def _extract_domain(self, target: str) -> str:
        """Extrait le domaine de l'URL cible"""
        parsed = urlparse(target)
        domain = parsed.netloc or parsed.path

        if ':' in domain:
            domain = domain.split(':')[0]

        if domain.startswith('www.'):
            domain = domain[4:]

        return domain

    def _generate_summary_report(self):
        """Génère un rapport de synthèse"""

        summary = Vulnerability(
        id=f"{self.wstg_id}-SUMMARY-1",
        name="Search Engine Discovery - Scan Summary",
        description=f"""
        ╔══════════════════════════════════════════════════════════════════╗
        ║ SCAN SUMMARY REPORT ║
        ╠══════════════════════════════════════════════════════════════════╣
        ║ Total fichiers vérifiés: {self.scan_results['total_checked']}
        ║ ┌─────────────────────────────────────────────────────────────┐
        ║ │ Fichiers accessibles (200 OK): {self.scan_results['accessible']:>6}
        ║ │ Fichiers protégés (403/401): {self.scan_results['forbidden']:>6}
        ║ │ Fichiers non trouvés (404): {self.scan_results['not_found']:>6}
        ║ │ Erreurs: {self.scan_results['errors']:>6}
        ║ └─────────────────────────────────────────────────────────────┘
        ║
        ║ Vulnérabilités critiques: {len([v for v in self.vulnerabilities if v.severity == Severity.CRITICAL])}
        ║ Vulnérabilités hautes: {len([v for v in self.vulnerabilities if v.severity == Severity.HIGH])}
        ║ Vulnérabilités moyennes: {len([v for v in self.vulnerabilities if v.severity == Severity.MEDIUM])}
        ║ Vulnérabilités basses: {len([v for v in self.vulnerabilities if v.severity == Severity.LOW])}
        ║
        ╚══════════════════════════════════════════════════════════════════╝
        """,
        severity=Severity.INFO,
        cvss=0.0,
        url=self.target,
        category="scan_summary",
        evidence=f"Fichiers analysés: {len(self.scan_results['files_found'])}",
        solution="Analyser les fichiers accessibles listés ci-dessus",
        references=[]
        )
        self.vulnerabilities.append(summary)

    def _get_path_solution(self, path: str) -> str:
        """Retourne la solution pour un chemin"""
        return """
        Sécuriser le répertoire:
        1. Mettre en place une authentification
        2. Désactiver l'indexation des répertoires
        3. Vérifier les permissions
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """Génère les instructions de vérification manuelle"""
        return {
        'title': f"Vérification manuelle: {vuln.name}",
        'steps': [
        f"1. Accédez à l'URL: {vuln.url_found}",
        "2. Vérifiez le contenu du fichier",
        "3. Identifiez toutes les données sensibles",
        "4. Évaluez l'impact potentiel"
        ],
        'commands': [
        f"curl -v {vuln.url_found}",
        f"curl {vuln.url_found} | head -100"
        ],
        'risk': "Exposition de données sensibles",
        'impact': "Peut permettre un accès non autorisé"
        }