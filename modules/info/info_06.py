# modules/info/info_06.py
"""
WSTG-INFO-06: Identify Application Entry Points
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional, Set
import urllib.parse
from collections import defaultdict

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_06(BaseModule):
    """
    Module d'identification des points d'entrée de l'application
    Découvre les paramètres, formulaires, endpoints API
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Identify Application Entry Points"
        self.wstg_id = "WSTG-INFO-06"
        self.description = "Identify all application entry points (parameters, forms, API endpoints)"

        self.entry_types = {
            'forms': [],
            'url_params': [],
            'cookies': [],
            'headers': [],
            'api_endpoints': [],
            'file_uploads': []
        }

        api_patterns = [
            r'/api/',
            r'/v[0-9]+/',
            r'/rest/',
            r'/graphql',
            r'/soap',
            r'/odata',
            r'/service',
            r'/ws',
            r'\.json',
            r'\.xml',
            r'\.do',
            r'\.action',
            r'\.php'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Identification des points d'entrée
        """
        self.logger.info(f" Scan Entry Points sur {self.target}")

        try:
            await self._analyze_page(self.target)

            pages = await self._crawl_site()
            for page in pages:
                await self._analyze_page(page)

            await self._analyze_javascript()
            await self._discover_api_endpoints()
            await self._analyze_cookies_headers()

            vuln = self._create_entry_points_report()
            if vuln:
                self.vulnerabilities.append(vuln)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test des points d'entrée trouvés
        """
        self.logger.info(f" Exploitation Entry Points sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'entry_points' and vuln.entry_points:
                tested = await self._test_entry_points(vuln.entry_points)
                if tested:
                    vuln.confirmed = True
                    vuln.test_results = tested
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _analyze_page(self, url: str):
        """
        Analyse une page pour trouver des points d'entrée
        """
        try:
            response, status, headers = await self.http.get(url)

            forms = self._extract_forms(response, url)
            self.entry_types['forms'].extend(forms)

            if '?' in url:
                params = self._extract_url_params(url)
                self.entry_types['url_params'].extend(params)

            api_endpoints = self._extract_api_endpoints(response, url)
            self.entry_types['api_endpoints'].extend(api_endpoints)

            uploads = self._extract_upload_points(response, url)
            self.entry_types['file_uploads'].extend(uploads)

        except Exception as e:
            self.logger.debug(f"Erreur analyse {url}: {e}")

    def _extract_forms(self, html: str, base_url: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
        forms = []
        form_pattern = r'<form.*?</form>'
        input_pattern = r'<input.*?>'
        select_pattern = r'<select.*?</select>'
        textarea_pattern = r'<textarea.*?</textarea>'

        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)
            enctype_match = re.search(r'enctype=["\'](.*?)["\']', form_html, re.IGNORECASE)

            fields = []

            for input_html in re.findall(input_pattern, form_html, re.IGNORECASE):
                field = self._parse_input_field(input_html)
                if field:
                    fields.append(field)

            for select_html in re.findall(select_pattern, form_html, re.DOTALL | re.IGNORECASE):
                field = self._parse_select_field(select_html)
                if field:
                    fields.append(field)

            for textarea_html in re.findall(textarea_pattern, form_html, re.DOTALL | re.IGNORECASE):
                field = self._parse_textarea_field(textarea_html)
                if field:
                    fields.append(field)

            action = action_match.group(1) if action_match else base_url
            if not action.startswith('http'):
                action = urllib.parse.urljoin(base_url, action)

            forms.append({
                'url': action,
                'method': method_match.group(1).upper() if method_match else 'GET',
                'enctype': enctype_match.group(1) if enctype_match else 'application/x-www-form-urlencoded',
                'fields': fields,
                'field_count': len(fields)
            })

        return forms

    def _parse_input_field(self, input_html: str) -> Optional[Dict]:
        """
        Parse un champ input
        """
        name_match = re.search(r'name=["\'](.*?)["\']', input_html, re.IGNORECASE)
        type_match = re.search(r'type=["\'](.*?)["\']', input_html, re.IGNORECASE)
        value_match = re.search(r'value=["\'](.*?)["\']', input_html, re.IGNORECASE)

        if name_match:
            return {
                'type': 'input',
                'name': name_match.group(1),
                'input_type': type_match.group(1) if type_match else 'text',
                'default_value': value_match.group(1) if value_match else '',
                'required': 'required' in input_html.lower()
            }
        return None

    def _parse_select_field(self, select_html: str) -> Optional[Dict]:
        """
        Parse un champ select
        """
        name_match = re.search(r'name=["\'](.*?)["\']', select_html, re.IGNORECASE)
        if name_match:
            options = re.findall(r'<option.*?value=["\'](.*?)["\']', select_html, re.IGNORECASE)
            return {
                'type': 'select',
                'name': name_match.group(1),
                'options': options,
                'option_count': len(options)
            }
        return None

    def _parse_textarea_field(self, textarea_html: str) -> Optional[Dict]:
        """
        Parse un champ textarea
        """
        name_match = re.search(r'name=["\'](.*?)["\']', textarea_html, re.IGNORECASE)
        if name_match:
            return {
                'type': 'textarea',
                'name': name_match.group(1)
            }
        return None

    def _extract_url_params(self, url: str) -> List[Dict]:
        """
        Extrait les paramètres d'URL
        """
        params = []
        parsed = urllib.parse.urlparse(url)
        query_params = urllib.parse.parse_qs(parsed.query)

        for param, values in query_params.items():
            params.append({
                'name': param,
                'values': values,
                'type': 'url_parameter'
            })

        return params

    def _extract_api_endpoints(self, html: str, base_url: str) -> List[Dict]:
        """
        Extrait les endpoints API du HTML
        """
        endpoints = []

        data_attrs = re.findall(r'data-[a-zA-Z-]+=["\'](.*?)["\']', html)
        for attr in data_attrs:
            if '/api/' in attr or '/v1/' in attr or '/rest/' in attr:
                if attr.startswith('/'):
                    attr = urllib.parse.urljoin(base_url, attr)
                endpoints.append({
                    'url': attr,
                    'source': 'data-attribute',
                    'type': 'api'
                })

        script_pattern = r'<script[^>]*>(.*?)</script>'
        for script in re.findall(script_pattern, html, re.DOTALL | re.IGNORECASE):
            url_matches = re.findall(r'["\'](/api/[^"\']*)["\']', script)
            for match in url_matches:
                full_url = urllib.parse.urljoin(base_url, match)
                endpoints.append({
                    'url': full_url,
                    'source': 'javascript',
                    'type': 'api'
                })

        return endpoints

    def _extract_upload_points(self, html: str, base_url: str) -> List[Dict]:
        """
        Extrait les points d'upload
        """
        uploads = []

        form_pattern = r'<form[^>]*enctype=["\']multipart/form-data["\'][^>]*>(.*?)</form>'
        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action = action_match.group(1) if action_match else base_url

            if not action.startswith('http'):
                action = urllib.parse.urljoin(base_url, action)

            file_inputs = re.findall(r'<input[^>]*type=["\']file["\'][^>]*>', form_html, re.IGNORECASE)
            if file_inputs:
                uploads.append({
                    'url': action,
                    'method': 'POST',
                    'file_inputs': len(file_inputs),
                    'type': 'file_upload'
                })

        return uploads

    async def _crawl_site(self, max_pages: int = 30) -> List[str]:
        """
        Explore le site pour trouver des pages
        """
        pages = [self.target]
        visited = set()

        while pages and len(visited) < max_pages:
            url = pages.pop(0)
            if url in visited:
                continue

            try:
                response, status, headers = await self.http.get(url)
                visited.add(url)

                links = re.findall(r'href=["\'](.*?)["\']', response, re.IGNORECASE)

                for link in links:
                    if link.startswith('http'):
                        full_url = link
                    elif link.startswith('/'):
                        full_url = urllib.parse.urljoin(self.target, link)
                    else:
                        continue

                    if full_url not in visited and full_url not in pages:
                        if self.target.split('//')[1].split('/')[0] in full_url:
                            pages.append(full_url)

            except Exception as e:
                continue

        return list(visited)

    async def _analyze_javascript(self):
        """
        Analyse les fichiers JavaScript pour trouver des endpoints
        """
        js_files = []

        for entry in self.entry_types['api_endpoints']:
            if entry['url'].endswith('.js'):
                js_files.append(entry['url'])

        for js_url in js_files[:10]:
            try:
                response, status, headers = await self.http.get(js_url)

                url_patterns = [
                    r'["\'](/api/[^"\']*)["\']',
                    r'["\'](/v[0-9]+/[^"\']*)["\']',
                    r'["\'](/rest/[^"\']*)["\']',
                    r'url:\s*["\']([^"\']+)["\']',
                    r'fetch\(["\']([^"\']+)["\']',
                    r'axios\.(?:get|post|put|delete)\(["\']([^"\']+)["\']'
                ]

                for pattern in url_patterns:
                    matches = re.findall(pattern, response)
                    for match in matches:
                        if match.startswith('/'):
                            match = urllib.parse.urljoin(self.target, match)
                        self.entry_types['api_endpoints'].append({
                            'url': match,
                            'source': js_url,
                            'type': 'api'
                        })

            except Exception as e:
                continue

    async def _discover_api_endpoints(self):
        """
        Découvre les endpoints API par brute-force
        """
        common_api_paths = [
            '/api', '/api/v1', '/api/v2', '/v1', '/v2',
            '/rest', '/rest/v1', '/graphql', '/swagger',
            '/api-docs', '/docs', '/swagger-ui.html',
            '/openapi.json', '/swagger.json', '/.well-known/openid-configuration'
        ]

        for path in common_api_paths:
            test_url = urllib.parse.urljoin(self.target, path)
            try:
                response, status, headers = await self.http.get(test_url)
                if status != 404:
                    self.entry_types['api_endpoints'].append({
                        'url': test_url,
                        'status': status,
                        'type': 'api_discovered'
                    })
            except:
                continue

    async def _analyze_cookies_headers(self):
        """
        Analyse les cookies et en-têtes
        """
        try:
            response, status, headers = await self.http.get(self.target)

            if 'set-cookie' in headers:
                cookies = headers['set-cookie']
                cookie_list = cookies.split(',')
                for cookie in cookie_list:
                    name = cookie.split('=')[0].strip()
                    self.entry_types['cookies'].append({
                        'name': name,
                        'full': cookie[:100]
                    })

            custom_headers = ['x-', 'x-custom', 'x-app', 'x-powered-by']
            for header, value in headers.items():
                if any(header.lower().startswith(ch) for ch in custom_headers):
                    self.entry_types['headers'].append({
                        'name': header,
                        'value': value
                    })

        except Exception as e:
            self.logger.debug(f"Erreur analyse cookies: {e}")

    def _create_entry_points_report(self) -> Vulnerability:
        """
        Crée un rapport des points d'entrée
        """
        total_points = sum(len(v) for v in self.entry_types.values())

        return Vulnerability(
            id=f"{self.wstg_id}-1",
            name="Application Entry Points Discovery",
            description=f"Discovered {total_points} potential entry points",
            severity=Severity.INFO,
            cvss=0.0,
            url=self.target,
            category='entry_points',
            entry_points=self.entry_types,
            evidence=f"Forms: {len(self.entry_types['forms'])}, "
            f"URL Params: {len(self.entry_types['url_params'])}, "
            f"API Endpoints: {len(self.entry_types['api_endpoints'])}, "
            f"File Uploads: {len(self.entry_types['file_uploads'])}",
            solution="Tester chaque point d'entrée pour les vulnérabilités courantes",
            references=[]
        )

    async def _test_entry_points(self, entry_points: Dict) -> List[Dict]:
        """
        Teste les points d'entrée pour des vulnérabilités basiques
        """
        results = []

        for form in entry_points.get('forms', [])[:5]:
            try:
                test_data = {}
                for field in form['fields']:
                    test_data[field['name']] = '<script>alert(1)</script>'

                if form['method'] == 'POST':
                    response, status, headers = await self.http.post(
                        form['url'],
                        data=test_data
                    )
                else:
                    response, status, headers = await self.http.get(
                        form['url'],
                        params=test_data
                    )

                if '<script>alert(1)</script>' in response:
                    results.append({
                        'type': 'form',
                        'url': form['url'],
                        'vulnerability': 'Possible XSS',
                        'confidence': 'low'
                    })

            except:
                continue

        return results

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': "Vérification manuelle des points d'entrée",
            'steps': [
                "1. Ouvrez les outils développeur (F12)",
                "2. Allez dans l'onglet 'Network'",
                "3. Naviguez sur le site",
                "4. Observez toutes les requêtes",
                "5. Notez les paramètres et endpoints",
                "6. Testez chaque point avec des payloads simples"
            ],
            'tools': [
                "Burp Suite (Proxy)",
                "ZAP Proxy",
                "Postman pour les API",
                "curl pour les tests manuels"
            ]
        }
