# modules/info/info_02.py
"""
WSTG-INFO-02: Fingerprint Web Server
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import socket
import ssl

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_02(BaseModule):
    """
    Module d'empreinte du serveur web
    Identifie le type et la version du serveur
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Fingerprint Web Server"
        self.wstg_id = "WSTG-INFO-02"
        self.description = "Identify web server type and version"

        # Signatures de serveurs
        self.server_signatures = {
        'Apache': {
        'patterns': ['Apache', 'apache', 'httpd'],
        'versions': r'Apache[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['Server']
        },
        'Nginx': {
        'patterns': ['nginx', 'Nginx'],
        'versions': r'nginx[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['Server']
        },
        'IIS': {
        'patterns': ['IIS', 'Microsoft-IIS'],
        'versions': r'Microsoft-IIS[/\s](\d+\.\d+)',
        'headers': ['Server', 'X-Powered-By']
        },
        'Tomcat': {
        'patterns': ['Tomcat', 'Apache-Coyote'],
        'versions': r'Apache-Coyote[/\s](\d+\.\d+)',
        'headers': ['Server', 'X-Powered-By']
        },
        'Jetty': {
        'patterns': ['Jetty'],
        'versions': r'Jetty[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['Server']
        },
        'Node.js': {
        'patterns': ['Node.js', 'nodejs'],
        'versions': r'Node\.js[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['X-Powered-By']
        },
        'Python': {
        'patterns': ['Python', 'WSGIServer'],
        'versions': r'Python[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['Server', 'X-Powered-By']
        },
        'Ruby': {
        'patterns': ['Ruby', 'Phusion', 'Passenger'],
        'versions': r'Ruby[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['X-Powered-By', 'Server']
        },
        'PHP': {
        'patterns': ['PHP'],
        'versions': r'PHP[/\s](\d+\.\d+(?:\.\d+)?)',
        'headers': ['X-Powered-By']
        }
        }

        # Méthodes de test
        self.test_methods = [
        'GET', 'HEAD', 'OPTIONS', 'TRACE', 'PROPFIND'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Fingerprinting du serveur
        """
        self.logger.info(f" Scan Fingerprint Web Server sur {self.target}")

        try:
            # 1. Analyser les en-têtes de réponse
            server_info = await self._analyze_headers()

            # 2. Tester différentes méthodes HTTP
            method_info = await self._test_http_methods()

            # 3. Analyser les pages d'erreur
            error_info = await self._analyze_error_pages()

            # 4. Tester le protocole SSL/TLS
            ssl_info = await self._analyze_ssl()

            # 5. Consolider les informations
            fingerprint = self._consolidate_fingerprint(
            server_info, method_info, error_info, ssl_info
            )

            # 6. Créer la vulnérabilité d'information
            vuln = self._create_vulnerability(fingerprint)
            if vuln:
                self.vulnerabilities.append(vuln)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirmation et recherche de vulnérabilités
        """
        self.logger.info(f" Exploitation Fingerprint sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Rechercher des vulnérabilités connues pour cette version
            cves = await self._search_known_vulnerabilities(vuln.fingerprint)

            if cves:
                vuln.confirmed = True
                vuln.cves = cves
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _analyze_headers(self) -> Dict:
        """
        Analyse les en-têtes HTTP
        """
        info = {
        'server': None,
        'powered_by': [],
        'cookies': [],
        'headers': {}
        }

        try:
            response, status, headers = await self.http.get(self.target)

            # En-tête Server
            if 'Server' in headers:
                info['server'] = headers['Server']

                # X-Powered-By
                if 'X-Powered-By' in headers:
                    info['powered_by'].append(headers['X-Powered-By'])

                    # Autres en-têtes révélateurs
                    reveal_headers = [
                    'X-AspNet-Version', 'X-AspNetMvc-Version',
                    'X-Generator', 'X-Drupal-Cache', 'X-Drupal-Dynamic-Cache',
                    'X-Varnish', 'X-Cache', 'X-Cache-Hits',
                    'X-Drupal-Route-Normalizer', 'X-UA-Compatible',
                    'X-Frame-Options', 'X-Content-Type-Options',
                    'X-XSS-Protection', 'X-Forwarded-For'
                    ]

                    for header in reveal_headers:
                        if header in headers:
                            info['headers'][header] = headers[header]

                            # Cookies
                            if 'Set-Cookie' in headers:
                                cookies = headers['Set-Cookie']
                                info['cookies'] = self._analyze_cookies(cookies)

        except Exception as e:
            self.logger.debug(f"Erreur analyse headers: {e}")

            return info

    def _analyze_cookies(self, cookie_str: str) -> List[Dict]:
        """
        Analyse les cookies pour identifier la technologie
        """
        cookies = []

        cookie_patterns = {
        'PHP': r'PHPSESSID',
        'Java': r'JSESSIONID',
        'ASP': r'ASP\.NET_SessionId',
        'Laravel': r'laravel_session',
        'Django': r'djdt|csrftoken',
        'Rails': r'_session',
        'Node': r'connect\.sid'
        }

        for tech, pattern in cookie_patterns.items():
            if re.search(pattern, cookie_str, re.IGNORECASE):
                cookies.append({'technology': tech, 'cookie': pattern})

                return cookies

    async def _test_http_methods(self) -> Dict:
        """
        Teste différentes méthodes HTTP en parallèle
        """
        import asyncio
        info = {'supported_methods': [], 'interesting_responses': {}}

        async def test_method(method):
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.request(method, self.target), timeout=5
                )
                if status != 405:
                    info['supported_methods'].append({'method': method, 'status': status})
                    if method == 'OPTIONS' and 'allow' in headers:
                        allowed = headers['allow'].split(',')
                        info['supported_methods'].extend([
                            {'method': m.strip(), 'source': 'OPTIONS'} for m in allowed
                        ])
            except Exception:
                pass

        await asyncio.gather(*[test_method(m) for m in self.test_methods],
                              return_exceptions=True)
        return info

    async def _analyze_error_pages(self) -> Dict:
        """
        Analyse les pages d'erreur pour identifier le serveur
        """
        info = {
        'error_signatures': []
        }

        # Tester différentes URLs inexistantes
        test_paths = [
        '/nonexistentpage',
        '/../..',
        '/%00',
        '/.env',
        '/.git/',
        '/.htaccess'
        ]

        error_patterns = {
        'Apache': r'Apache[\s/\d.]*?Server',
        'Nginx': r'nginx[/\d.]*',
        'IIS': r'Microsoft-IIS|IIS[/\s]\d+',
        'Tomcat': r'Apache Tomcat[/\s]\d+',
        'JBoss': r'JBoss',
        'WebSphere': r'WebSphere',
        'Oracle': r'Oracle',
        'PHP': r'PHP Warning|Fatal error',
        'Python': r'Traceback \(most recent call last\)',
        'Ruby': r'Ruby on Rails',
        'Node': r'Node\.js'
        }

        import asyncio

        async def test_path(path):
            try:
                test_url = urllib.parse.urljoin(self.target, path)
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5
                )
                for server, pattern in error_patterns.items():
                    if re.search(pattern, response, re.IGNORECASE):
                        info['error_signatures'].append({
                            'server': server, 'path': path, 'pattern': pattern
                        })
            except Exception:
                pass

        await asyncio.gather(*[test_path(p) for p in test_paths],
                              return_exceptions=True)
        return info

    async def _analyze_ssl(self) -> Dict:
        """
        Analyse la configuration SSL/TLS
        """
        info = {
        'ssl_version': None,
        'certificate': None,
        'ciphers': []
        }

        try:
            # Extraire le hostname
            hostname = self._extract_hostname(self.target)
            port = 443 if self.target.startswith('https') else 80

            if port == 443:
                context = ssl.create_default_context()
                with socket.create_connection((hostname, port), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        info['ssl_version'] = ssock.version()

                        cert = ssock.getpeercert()
                        info['certificate'] = {
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'expires': cert.get('notAfter'),
                        'serial': cert.get('serialNumber')
                        }

        except Exception as e:
            self.logger.debug(f"Erreur analyse SSL: {e}")

        return info

    def _extract_hostname(self, url: str) -> str:
        """
        Extrait le hostname de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.netloc or parsed.path
        if ':' in hostname:
            hostname = hostname.split(':')[0]
        return hostname

    def _consolidate_fingerprint(self, *info_dicts) -> Dict:
        """
        Consolide toutes les informations de fingerprint
        """
        fingerprint = {
            'server': None,
            'version': None,
            'technology_stack': [],
            'confidence': 0.0,
            'details': {}
        }

        # Fusionner toutes les informations
        all_info = {}
        for info in info_dicts:
            if info:
                all_info.update(info)

        # Identifier le serveur
        server_candidates = []

        if all_info.get('server'):
            server_candidates.append({
                'name': 'Server header',
                'value': all_info['server'],
                'confidence': 0.9
            })

        for powered in all_info.get('powered_by', []):
            for server, sig in self.server_signatures.items():
                if any(pattern in powered for pattern in sig['patterns']):
                    server_candidates.append({
                        'name': server, 'value': powered, 'confidence': 0.8
                    })

        for cookie in all_info.get('cookies', []):
            server_candidates.append({
                'name': cookie.get('technology', '?'),
                'value': cookie.get('cookie', ''),
                'confidence': 0.7
            })

        for error in all_info.get('error_signatures', []):
            server_candidates.append({
                'name': error.get('server', '?'),
                'value': error.get('pattern', ''),
                'confidence': 0.6
            })

        # Sélectionner le meilleur candidat
        if server_candidates:
            best = max(server_candidates, key=lambda x: x['confidence'])
            fingerprint['server'] = best['name']
            fingerprint['confidence'] = best['confidence']

            # Extraire la version
            for server, sig in self.server_signatures.items():
                if fingerprint['server'] in sig['patterns'][0]:
                    version_match = re.search(sig['versions'], best['value'])
                    if version_match:
                        fingerprint['version'] = version_match.group(1)
                    break

        fingerprint['details'] = all_info
        return fingerprint

    async def _search_known_vulnerabilities(self, fingerprint: Dict) -> List[Dict]:
        """
        Recherche des vulnérabilités connues pour cette version
        """
        cves = []

        if not fingerprint.get('server') or not fingerprint.get('version'):
            return cves

            # Simuler une recherche (dans la vraie vie, appeler une API CVE)
            server = fingerprint['server'].lower()
            version = fingerprint['version']

            common_vulns = {
            'apache': {
            '2.4.49': ['CVE-2021-41773', 'Path traversal'],
            '2.4.50': ['CVE-2021-42013', 'Path traversal'],
            '2.2.0': ['CVE-2011-3192', 'Range filter DoS']
            },
            'nginx': {
            '1.20.0': ['CVE-2021-23017', 'DNS resolver'],
            '1.18.0': ['CVE-2020-12440', 'Request smuggling']
            },
            'iis': {
            '10.0': ['CVE-2021-31166', 'HTTP protocol stack'],
            '8.5': ['CVE-2017-7269', 'Buffer overflow']
            }
            }

            if server in common_vulns:
                for v_version, vuln_info in common_vulns[server].items():
                    if version.startswith(v_version.split('.')[0]):
                        cves.append({
                        'id': vuln_info[0],
                        'description': vuln_info[1],
                        'version_affected': v_version
                        })

                        return cves

    def _create_vulnerability(self, fingerprint: Dict) -> Optional[Vulnerability]:
        """
        Crée une vulnérabilité d'information
        """
        if not fingerprint.get('server'):
            return None

            return Vulnerability(
            id=f"{self.wstg_id}-1",
            name="Web Server Fingerprint",
            description=f"Web server identified as {fingerprint['server']} {fingerprint.get('version', 'unknown')}",
            severity=Severity.INFO,
            cvss=0.0,
            url=self.target,
            fingerprint=fingerprint,
            evidence=f"Server: {fingerprint['server']} (confidence: {fingerprint['confidence']:.1%})",
            solution="""
            Pour réduire l'exposition:
            1. Configurer le serveur pour masquer la version (ServerTokens Minimal)
            2. Supprimer les en-têtes X-Powered-By
            3. Utiliser des pages d'erreur personnalisées
            4. Mettre à jour régulièrement le serveur
            """,
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
            "https://cve.mitre.org/"
            ]
            )

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle du fingerprint serveur",
        'steps': [
        "1. Utilisez curl pour voir les en-têtes:",
        f" curl -I {self.target}",
        "2. Utilisez nmap pour plus de détails:",
        f" nmap -sV -p 80,443 {self._extract_hostname(self.target)}",
        "3. Utilisez whatweb:",
        f" whatweb {self.target}",
        "4. Vérifiez les vulnérabilités connues sur https://cve.mitre.org/"
        ],
        'commands': f"""
        # En-têtes HTTP
        curl -I {self.target}
        curl -X OPTIONS {self.target} -v

        # Scan de versions
        nmap -sV -p 80,443 {self._extract_hostname(self.target)}
        whatweb {self.target}

        # Analyse SSL
        testssl.sh {self._extract_hostname(self.target)}
        """,
        'risk': "L'information de version peut aider un attaquant à cibler des vulnérabilités connues"
        }