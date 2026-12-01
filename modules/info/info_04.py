# modules/info/info_04.py
"""
WSTG-INFO-04: Enumerate Applications on Webserver
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse
from collections import defaultdict

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_04(BaseModule):
    """
    Module d'énumération des applications sur le serveur
    Découvre les applications et sous-domaines
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Enumerate Applications on Webserver"
        self.wstg_id = "WSTG-INFO-04"
        self.description = "Discover applications and subdomains on the server"

        self.wordlists = {
            'directories': load_payloads('common_directories.txt'),
            'files': load_payloads('common_files.txt'),
            'subdomains': load_payloads('common_subdomains.txt'),
            'extensions': load_payloads('common_extensions.txt')
        }

        self.app_signatures = {
            'WordPress': {
                'paths': ['/wp-admin', '/wp-content', '/wp-includes', '/wp-login.php'],
                'files': ['/wp-config.php', '/xmlrpc.php', '/wp-json/'],
                'headers': ['X-Powered-By: WordPress']
            },
            'Drupal': {
                'paths': ['/node', '/user', '/modules', '/sites'],
                'files': ['/CHANGELOG.txt', '/INSTALL.txt', '/UPGRADE.txt'],
                'headers': ['X-Drupal-Cache']
            },
            'Joomla': {
                'paths': ['/administrator', '/components', '/modules', '/plugins'],
                'files': ['/configuration.php', '/htaccess.txt', '/robots.txt'],
                'headers': ['X-Content-Encoded-By: Joomla']
            },
            'Magento': {
                'paths': ['/admin', '/skin', '/media', '/var'],
                'files': ['/app/etc/local.xml', '/downloader'],
                'headers': ['X-Magento-Tags']
            },
            'PrestaShop': {
                'paths': ['/admin', '/img', '/modules', '/themes'],
                'files': ['/config/settings.inc.php', '/install'],
                'headers': ['PrestaShop']
            },
            'Laravel': {
                'paths': ['/public', '/storage', '/vendor'],
                'files': ['/.env', '/artisan'],
                'headers': ['X-Powered-By: Laravel']
            },
            'Symfony': {
                'paths': ['/app.php', '/app_dev.php', '/config.php'],
                'files': ['/web/config.php'],
                'headers': ['X-Symfony']
            },
            'Django': {
                'paths': ['/admin', '/static', '/media'],
                'files': ['/settings.py', '/manage.py'],
                'headers': ['X-Django']
            },
            'Rails': {
                'paths': ['/assets', '/packs', '/rails'],
                'files': ['/Gemfile', '/config.ru'],
                'headers': ['X-Powered-By: Phusion Passenger']
            },
            'ASP.NET': {
                'paths': ['/Web.config', '/bin', '/App_Data'],
                'files': ['/web.config', '/global.asax'],
                'headers': ['X-AspNet-Version', 'X-AspNetMvc-Version']
            },
            'Tomcat': {
                'paths': ['/manager', '/host-manager', '/examples'],
                'files': ['/README.txt', '/RELEASE-NOTES.txt'],
                'headers': ['Server: Apache-Coyote']
            },
            'Jenkins': {
                'paths': ['/jenkins', '/hudson'],
                'files': ['/script', '/cli'],
                'headers': ['X-Jenkins']
            },
            'GitLab': {
                'paths': ['/gitlab', '/help', '/explore'],
                'files': ['/assets/gitlab_logo.png'],
                'headers': ['X-Gitlab']
            }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Énumération des applications
        """
        self.logger.info(f" Scan Enumerate Applications sur {self.target}")

        try:
            subdomains = await self._discover_subdomains()
            self.logger.info(f" {len(subdomains)} sous-domaines trouvés")

            directories = await self._discover_directories()
            self.logger.info(f" {len(directories)} répertoires trouvés")

            files = await self._discover_files()
            self.logger.info(f" {len(files)} fichiers trouvés")

            applications = await self._identify_applications(subdomains + directories + files)

            await self._create_discovery_vulnerabilities(
                subdomains, directories, files, applications
            )

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Validation des découvertes
        """
        self.logger.info(f" Exploitation Enumerate Applications sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'subdomain':
                accessed = await self._check_subdomain_access(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _discover_subdomains(self) -> List[Dict]:
        """
        Découvre les sous-domaines
        """
        subdomains = []
        domain = self._extract_domain(self.target)

        for sub in self.wordlists['subdomains']:
            test_domain = f"http://{sub}.{domain}"

            try:
                response, status, headers = await self.http.get(
                    test_domain,
                    timeout=5
                )

                if status != 404:
                    subdomains.append({
                        'url': test_domain,
                        'status': status,
                        'type': 'subdomain',
                        'name': sub
                    })

            except Exception as e:
                continue

        return subdomains

    async def _discover_directories(self) -> List[Dict]:
        """
        Découvre les répertoires
        """
        directories = []

        for directory in self.wordlists['directories']:
            test_url = urllib.parse.urljoin(self.target, directory)

            try:
                response, status, headers = await self.http.get(test_url)

                if status != 404:
                    directories.append({
                        'url': test_url,
                        'status': status,
                        'type': 'directory',
                        'name': directory
                    })

            except Exception as e:
                continue

        return directories

    async def _discover_files(self) -> List[Dict]:
        """
        Découvre les fichiers
        """
        files = []

        for filename in self.wordlists['files']:
            for ext in self.wordlists['extensions']:
                test_url = urllib.parse.urljoin(self.target, f"{filename}{ext}")

                try:
                    response, status, headers = await self.http.get(test_url)

                    if status == 200:
                        files.append({
                            'url': test_url,
                            'status': status,
                            'type': 'file',
                            'name': f"{filename}{ext}",
                            'size': len(response)
                        })
                        break

                except Exception as e:
                    continue

        return files

    async def _identify_applications(self, discovered: List[Dict]) -> List[Dict]:
        """
        Identifie les applications basées sur les découvertes
        """
        applications = []

        for app_name, signatures in self.app_signatures.items():
            found_paths = []
            found_files = []

            for item in discovered:
                url = item['url']
                for path in signatures.get('paths', []):
                    if path in url:
                        found_paths.append(path)

                for file in signatures.get('files', []):
                    if file in url:
                        found_files.append(file)

            if len(found_paths) + len(found_files) >= 2:
                applications.append({
                    'name': app_name,
                    'confidence': (len(found_paths) + len(found_files)) / 3,
                    'paths': found_paths,
                    'files': found_files
                })

        return applications

    async def _create_discovery_vulnerabilities(self, subdomains: List[Dict],
                                                directories: List[Dict],
                                                files: List[Dict],
                                                applications: List[Dict]):
        """
        Crée les vulnérabilités de découverte
        """
        for sub in subdomains:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-SUB-{len(self.vulnerabilities)+1}",
                name="Subdomain Discovery",
                description=f"Subdomain discovered: {sub['name']}",
                severity=Severity.INFO,
                cvss=0.0,
                url=sub['url'],
                category='subdomain',
                evidence=f"Status: {sub['status']}",
                solution="Évaluer la nécessité de ce sous-domaine et le sécuriser",
                references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/04-Enumerate_Applications_on_Webserver"]
            )
            self.vulnerabilities.append(vuln)

        sensitive_dirs = ['admin', 'backup', 'config', 'private', 'secure']
        for dir in directories:
            if any(s in dir['name'] for s in sensitive_dirs):
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-DIR-{len(self.vulnerabilities)+1}",
                    name="Sensitive Directory Discovery",
                    description=f"Sensitive directory found: {dir['name']}",
                    severity=Severity.MEDIUM,
                    cvss=4.0,
                    url=dir['url'],
                    category='directory',
                    evidence=f"Status: {dir['status']}",
                    solution="Protéger ce répertoire par authentification",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        for file in files:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-FILE-{len(self.vulnerabilities)+1}",
                name="File Discovery",
                description=f"File found: {file['name']}",
                severity=Severity.LOW,
                cvss=2.0,
                url=file['url'],
                category='file',
                evidence=f"Size: {file['size']} bytes",
                solution="Vérifier si ce fichier doit être public",
                references=[]
            )
            self.vulnerabilities.append(vuln)

        for app in applications:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-APP-{len(self.vulnerabilities)+1}",
                name="Application Identification",
                description=f"Application identified: {app['name']} (confidence: {app['confidence']:.1%})",
                severity=Severity.INFO,
                cvss=0.0,
                url=self.target,
                category='application',
                evidence=f"Found: {', '.join(app['paths'] + app['files'])}",
                solution=f"Mettre à jour régulièrement {app['name']} et suivre les vulnérabilités connues",
                references=[]
            )
            self.vulnerabilities.append(vuln)

    def _extract_domain(self, url: str) -> str:
        """
        Extrait le domaine de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        if ':' in domain:
            domain = domain.split(':')[0]
        return domain

    async def _check_subdomain_access(self, vuln: Vulnerability) -> bool:
        """
        Vérifie l'accès à un sous-domaine
        """
        try:
            response, status, headers = await self.http.get(vuln.url)
            return status == 200 and len(response) > 100
        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': "Vérification manuelle des applications découvertes",
            'steps': [
                f"1. Accédez à: {vuln.url}",
                "2. Observez le contenu",
                "3. Vérifiez les fonctionnalités disponibles",
                "4. Testez les accès par défaut",
                "5. Recherchez des vulnérabilités connues"
            ],
            'tools': [
                "curl: curl -I {vuln.url}",
                "nmap: nmap -sV {domain}",
                "whatweb: whatweb {vuln.url}"
            ]
        }
