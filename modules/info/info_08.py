# modules/info/info_08.py
"""
WSTG-INFO-08: Fingerprint Web Application Framework
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import hashlib
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_08(BaseModule):
    """
    Module d'empreinte du framework applicatif
    Identifie le framework, CMS, bibliothèques utilisées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Fingerprint Web Application Framework"
        self.wstg_id = "WSTG-INFO-08"
        self.description = "Identify web application framework and components"

        self.framework_signatures = {
            'Laravel': {
                'headers': ['X-Powered-By: Laravel'],
                'cookies': ['laravel_session'],
                'paths': ['/laravel-websocket', '/telescope'],
                'files': ['/artisan', '/composer.json', '/.env'],
                'html': ['csrf-token', 'laravel'],
                'version': r'Laravel[/\s](\d+\.\d+)'
            },
            'Symfony': {
                'headers': ['X-Symfony'],
                'cookies': ['symfony'],
                'paths': ['/app.php', '/app_dev.php', '/config.php'],
                'files': ['/composer.json', '/app/config'],
                'html': ['sf_admin', 'symfony'],
                'version': r'Symfony[/\s](\d+\.\d+)'
            },
            'CodeIgniter': {
                'headers': ['X-Powered-By: CodeIgniter'],
                'cookies': ['ci_session'],
                'paths': ['/index.php'],
                'files': ['/application/config'],
                'html': ['codeigniter'],
                'version': r'CodeIgniter[/\s](\d+\.\d+)'
            },
            'CakePHP': {
                'headers': ['X-CakePHP'],
                'cookies': ['CAKEPHP'],
                'paths': ['/cake'],
                'files': ['/app/Config'],
                'html': ['cake'],
                'version': r'CakePHP[/\s](\d+\.\d+)'
            },
            'Yii': {
                'headers': ['X-Powered-By: Yii'],
                'cookies': ['_csrf'],
                'paths': ['/yii'],
                'files': ['/yii', '/requirements.php'],
                'html': ['yii'],
                'version': r'Yii[/\s](\d+\.\d+)'
            },
            'Django': {
                'headers': ['X-Django'],
                'cookies': ['csrftoken', 'sessionid'],
                'paths': ['/admin', '/static/admin'],
                'files': ['/settings.py', '/manage.py', '/requirements.txt'],
                'html': ['csrfmiddlewaretoken', 'django'],
                'version': r'Django[/\s](\d+\.\d+)'
            },
            'Flask': {
                'headers': ['X-Flask'],
                'cookies': ['session'],
                'paths': ['/flask'],
                'files': ['/app.py', '/requirements.txt'],
                'html': ['flask'],
                'version': r'Flask[/\s](\d+\.\d+)'
            },
            'FastAPI': {
                'headers': ['X-FastAPI'],
                'cookies': [],
                'paths': ['/docs', '/redoc', '/openapi.json'],
                'files': ['/main.py'],
                'html': ['fastapi'],
                'version': r'FastAPI[/\s](\d+\.\d+)'
            },
            'Ruby on Rails': {
                'headers': ['X-Powered-By: Phusion', 'X-Rails'],
                'cookies': ['_session_id'],
                'paths': ['/assets', '/rails'],
                'files': ['/Gemfile', '/config.ru'],
                'html': ['csrf-param', 'rails'],
                'version': r'Rails[/\s](\d+\.\d+)'
            },
            'Sinatra': {
                'headers': ['X-Powered-By: Sinatra'],
                'cookies': [],
                'paths': [],
                'files': ['/Gemfile'],
                'html': ['sinatra'],
                'version': r'Sinatra[/\s](\d+\.\d+)'
            },
            'Spring': {
                'headers': ['X-Application-Context'],
                'cookies': ['JSESSIONID'],
                'paths': ['/spring', '/swagger'],
                'files': ['/application.properties', '/pom.xml'],
                'html': ['spring'],
                'version': r'Spring[/\s](\d+\.\d+)'
            },
            'Struts': {
                'headers': ['X-Struts'],
                'cookies': ['JSESSIONID'],
                'paths': ['/struts'],
                'files': ['/struts.xml'],
                'html': ['struts'],
                'version': r'Struts[/\s](\d+\.\d+)'
            },
            'JSF': {
                'headers': ['X-Powered-By: JSF'],
                'cookies': ['JSESSIONID'],
                'paths': ['/javax.faces.resource'],
                'files': ['/web.xml', '/faces-config.xml'],
                'html': ['javax.faces'],
                'version': r'JSF[/\s](\d+\.\d+)'
            },
            'React': {
                'headers': [],
                'cookies': [],
                'paths': ['/static/js'],
                'files': [],
                'html': ['react', 'ReactDOM', 'create-react-app'],
                'version': r'React[/\s](\d+\.\d+)'
            },
            'Angular': {
                'headers': [],
                'cookies': [],
                'paths': ['/main.js', '/polyfills.js'],
                'files': [],
                'html': ['ng-version', 'angular'],
                'version': r'Angular[/\s](\d+\.\d+)'
            },
            'Vue.js': {
                'headers': [],
                'cookies': [],
                'paths': ['/app.js'],
                'files': [],
                'html': ['vue', 'v-', 'VueJS'],
                'version': r'Vue\.js[/\s](\d+\.\d+)'
            },
            'WordPress': {
                'headers': [],
                'cookies': ['wordpress_', 'wp-settings'],
                'paths': ['/wp-content', '/wp-includes', '/wp-admin'],
                'files': ['/wp-config.php', '/xmlrpc.php'],
                'html': ['wp-', 'wordpress'],
                'version': r'WordPress[/\s](\d+\.\d+)'
            },
            'Drupal': {
                'headers': ['X-Drupal-Cache'],
                'cookies': ['Drupal'],
                'paths': ['/sites', '/modules', '/themes'],
                'files': ['/CHANGELOG.txt', '/INSTALL.txt'],
                'html': ['drupal'],
                'version': r'Drupal[/\s](\d+\.\d+)'
            },
            'Joomla': {
                'headers': [],
                'cookies': ['joomla'],
                'paths': ['/administrator', '/components', '/modules'],
                'files': ['/configuration.php'],
                'html': ['joomla'],
                'version': r'Joomla[/\s](\d+\.\d+)'
            },
            'Magento': {
                'headers': ['X-Magento'],
                'cookies': ['mage-'],
                'paths': ['/skin', '/media', '/var'],
                'files': ['/app/etc/local.xml'],
                'html': ['magento'],
                'version': r'Magento[/\s](\d+\.\d+)'
            }
        }

        self.file_hashes = {
            'wordpress': {
                '/wp-login.php': 'ed7b9c0f0c0d0c0c0c0c0c0c0c0c0c0c',
                '/xmlrpc.php': 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6'
            },
            'drupal': {
                '/CHANGELOG.txt': 'drupal_changelog_hash',
                '/INSTALL.txt': 'drupal_install_hash'
            }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Fingerprinting du framework
        """
        self.logger.info(f" Scan Fingerprint Web Framework sur {self.target}")

        try:
            evidence = await self._collect_evidence()
            self.logger.info(" Collecte des indices terminée")

            frameworks = self._analyze_evidence(evidence)

            await self._verify_file_hashes(frameworks)

            for framework, info in frameworks.items():
                vuln = self._create_framework_vulnerability(framework, info)
                self.vulnerabilities.append(vuln)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Recherche de vulnérabilités pour le framework
        """
        self.logger.info(f" Exploitation Fingerprint Framework sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.framework_detected:
                cves = await self._search_framework_vulnerabilities(
                    vuln.framework_name,
                    vuln.framework_version
                )

                if cves:
                    vuln.confirmed = True
                    vuln.cves = cves
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _collect_evidence(self) -> Dict:
        """
        Collecte tous les indices possibles
        """
        evidence = {
            'headers': {},
            'cookies': [],
            'paths': [],
            'files': {},
            'html': [],
            'scripts': []
        }

        try:
            response, status, headers = await self.http.get(self.target)
            evidence['headers'] = headers
            evidence['html'] = response

            if 'set-cookie' in headers:
                evidence['cookies'] = headers['set-cookie'].split(',')

            paths = re.findall(r'["\'](/(?:[^"\']+?))["\']', response)
            evidence['paths'] = list(set(paths))

            scripts = re.findall(r'<script[^>]+src=["\'](.*?)["\']', response)
            evidence['scripts'] = list(set(scripts))

            for path in ['/composer.json', '/package.json', '/Gemfile', '/requirements.txt']:
                file_url = urllib.parse.urljoin(self.target, path)
                try:
                    file_response, file_status, _ = await self.http.get(file_url)
                    if file_status == 200:
                        evidence['files'][path] = file_response[:1000]
                except:
                    continue

        except Exception as e:
            self.logger.debug(f"Erreur collecte evidence: {e}")

        return evidence

    def _analyze_evidence(self, evidence: Dict) -> Dict:
        """
        Analyse les indices pour identifier les frameworks
        """
        detected = {}

        for framework_name, signatures in self.framework_signatures.items():
            score = 0
            max_score = 0
            version = None
            evidence_found = []

            for header_sig in signatures.get('headers', []):
                max_score += 10
                if ': ' not in header_sig:
                    continue
                header_name, header_value = header_sig.split(': ', 1)
                if header_name in evidence['headers']:
                    if header_value in evidence['headers'][header_name]:
                        score += 10
                        evidence_found.append(f"Header: {header_sig}")

            for cookie_sig in signatures.get('cookies', []):
                max_score += 5
                for cookie in evidence['cookies']:
                    if cookie_sig in cookie:
                        score += 5
                        evidence_found.append(f"Cookie: {cookie_sig}")

            for path_sig in signatures.get('paths', []):
                max_score += 3
                for path in evidence['paths']:
                    if path_sig in path:
                        score += 3
                        evidence_found.append(f"Path: {path_sig}")

            for file_sig in signatures.get('files', []):
                max_score += 8
                if file_sig in evidence['files']:
                    score += 8
                    evidence_found.append(f"File: {file_sig}")

            for html_sig in signatures.get('html', []):
                max_score += 2
                if html_sig in evidence['html']:
                    score += 2
                    evidence_found.append(f"HTML: {html_sig}")

            if 'version' in signatures and score > 0:
                version_match = re.search(
                    signatures['version'],
                    str(evidence['headers']) + evidence['html']
                )
                if version_match:
                    version = version_match.group(1)

            if max_score > 0 and score > 0:
                confidence = (score / max_score) * 100
                if confidence >= 20:
                    detected[framework_name] = {
                        'confidence': confidence,
                        'version': version,
                        'evidence': evidence_found[:5],
                        'score': score,
                        'max_score': max_score
                    }

        return dict(sorted(detected.items(), key=lambda x: x[1]['confidence'], reverse=True))

    async def _verify_file_hashes(self, frameworks: Dict):
        """
        Vérifie les empreintes de fichiers pour confirmation
        """
        for framework in frameworks:
            if framework.lower() in self.file_hashes:
                for file_path, expected_hash in self.file_hashes[framework.lower()].items():
                    file_url = urllib.parse.urljoin(self.target, file_path)
                    try:
                        response, status, _ = await self.http.get(file_url)
                        if status == 200:
                            actual_hash = hashlib.md5(response.encode()).hexdigest()
                            if actual_hash == expected_hash:
                                frameworks[framework]['confidence'] = min(
                                    frameworks[framework]['confidence'] + 20,
                                    100
                                )
                                frameworks[framework]['evidence'].append(
                                    f"File hash match: {file_path}"
                                )
                    except:
                        continue

    async def _search_framework_vulnerabilities(self, framework: str, version: str) -> List[Dict]:
        """
        Recherche des vulnérabilités connues pour ce framework/version
        """
        cves = []

        common_vulns = {
            'WordPress': {
                '5.8': ['CVE-2021-44223', 'XSS in block editor'],
                '5.7': ['CVE-2021-29447', 'XXE in media handling']
            },
            'Drupal': {
                '7': ['CVE-2018-7600', 'Drupalgeddon 2'],
                '8': ['CVE-2018-7602', 'Drupalgeddon 3']
            },
            'Laravel': {
                '5.8': ['CVE-2019-9081', 'SQL injection'],
                '6.0': ['CVE-2019-11048', 'Mass assignment']
            },
            'Django': {
                '3.0': ['CVE-2020-9402', 'SQL injection in GIS'],
                '2.2': ['CVE-2019-14232', 'Denial of service']
            }
        }

        if framework in common_vulns:
            if version:
                base_version = '.'.join(version.split('.')[:2])
                if base_version in common_vulns[framework]:
                    for cve_id, desc in common_vulns[framework][base_version]:
                        cves.append({
                            'id': cve_id,
                            'description': desc,
                            'version_affected': base_version
                        })

        return cves

    def _create_framework_vulnerability(self, framework: str, info: Dict) -> Vulnerability:
        """
        Crée une vulnérabilité d'information
        """
        return Vulnerability(
            id=f"{self.wstg_id}-{hash(framework) % 1000}",
            name=f"Framework Detection - {framework}",
            description=f"Framework identified with {info['confidence']:.1f}% confidence",
            severity=Severity.INFO,
            cvss=0.0,
            url=self.target,
            category='framework_detection',
            framework_name=framework,
            framework_version=info.get('version', 'unknown'),
            confidence=info['confidence'],
            evidence='\n'.join(info.get('evidence', [])),
            solution=f"""
        Framework détecté: {framework} {info.get('version', 'unknown')}

        Actions recommandées:
        1. Mettre à jour vers la dernière version stable
        2. Vérifier les vulnérabilités connues pour cette version
        3. Suivre les bonnes pratiques de sécurité du framework
        4. Désactiver les informations de version dans les en-têtes
        5. Auditer régulièrement les dépendances

        Ressources:
        - Site officiel: https://{framework.lower()}.org
        - Base CVE: https://cve.mitre.org/cgi-bin/cvekey.cgi?keyword={framework}
        """,
            references=[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
                f"https://{framework.lower()}.org/security"
            ]
        )

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.framework_name}",
            'steps': [
                "1. Utilisez des outils de fingerprinting:",
                " - whatweb",
                " - wappalyzer (extension navigateur)",
                " - builtwith.com",
                "2. Vérifiez les fichiers caractéristiques:",
                f" - {self.target}/composer.json",
                f" - {self.target}/package.json",
                f" - {self.target}/Gemfile",
                "3. Examinez les en-têtes HTTP",
                "4. Inspectez le code source (F12)",
                "5. Vérifiez la version exacte"
            ],
            'tools': f"""
        # whatweb
        whatweb {self.target}

        # curl headers
        curl -I {self.target}

        # wappalyzer
        https://www.wappalyzer.com/

        # builtwith
        https://builtwith.com/{urllib.parse.urlparse(self.target).netloc}
        """
        }
