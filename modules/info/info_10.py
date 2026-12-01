# modules/info/info_10.py
"""
WSTG-INFO-10: Map Application Architecture (API)
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_10(BaseModule):
    """
    Module de cartographie des API
    Identifie les endpoints API, méthodes, paramètres, authentification
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Map API Architecture"
        self.wstg_id = "WSTG-INFO-10"
        self.description = "Map the API architecture and endpoints"

        self.apis = {
            'rest': [],
            'graphql': [],
            'soap': [],
            'websocket': [],
            'rpc': []
        }

        self.api_patterns = {
            'rest': {
                'paths': [
                    r'/api/', r'/v\d+/', r'/rest/', r'/service/',
                    r'/users?', r'/posts?', r'/comments?', r'/products?',
                    r'/orders?', r'/payments?', r'/auth/', r'/login',
                    r'/register', r'/profile', r'/settings', r'/config'
                ],
                'extensions': ['.json', '.xml', '.yaml', '.yml'],
                'methods': ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']
            },
            'graphql': {
                'paths': [
                    r'/graphql', r'/gql', r'/query', r'/api/graphql',
                    r'/graphiql', r'/playground'
                ],
                'indicators': ['__schema', 'query', 'mutation', 'subscription']
            },
            'soap': {
                'paths': [
                    r'/soap', r'/wsdl', r'/service.asmx', r'/endpoint',
                    r'\.wsdl', r'\.svc'
                ],
                'indicators': ['<soap:', 'Envelope', 'Body', 'xmlns:soap']
            },
            'websocket': {
                'paths': [
                    r'/ws', r'/websocket', r'/socket', r'/stream'
                ],
                'protocols': ['ws://', 'wss://']
            },
            'rpc': {
                'paths': [
                    r'/rpc', r'/xmlrpc', r'/jsonrpc', r'/api/rpc'
                ],
                'indicators': ['jsonrpc', 'method', 'params', 'id']
            }
        }

        self.docs_files = [
            '/swagger', '/swagger-ui', '/swagger.json', '/swagger.yaml',
            '/api-docs', '/docs', '/redoc', '/openapi.json', '/openapi.yaml',
            '/graphiql', '/graphql/playground', '/graphql/schema',
            '/wsdl', '/?wsdl', '/service.wsdl'
        ]

        self.http_methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Découverte des API
        """
        self.logger.info(f" Scan Map API Architecture sur {self.target}")

        try:
            await self._find_api_documentation()
            await self._discover_api_endpoints()
            await self._analyze_api_endpoints()
            await self._test_http_methods()
            await self._identify_parameters()
            await self._test_authentication()
            await self._create_api_vulnerabilities()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test des API découvertes
        """
        self.logger.info(f" Exploitation API Architecture sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'api_endpoint':
                accessed = await self._test_unauthenticated_access(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_api_documentation(self):
        """
        Cherche les fichiers de documentation d'API
        """
        for doc in self.docs_files:
            test_url = urllib.parse.urljoin(self.target, doc)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    api_type = self._identify_doc_type(test_url, response)

                    self.apis[api_type].append({
                        'url': test_url,
                        'type': 'documentation',
                        'api_type': api_type,
                        'status': status,
                        'content_type': headers.get('content-type', '')
                    })

                    self.logger.info(f" Documentation trouvée: {test_url} ({api_type})")

            except Exception as e:
                continue

    def _identify_doc_type(self, url: str, content: str) -> str:
        """
        Identifie le type de documentation
        """
        if 'swagger' in url.lower() or 'openapi' in url.lower():
            return 'rest'
        elif 'graphql' in url.lower() or 'graphiql' in url.lower():
            return 'graphql'
        elif 'wsdl' in url.lower():
            return 'soap'
        else:
            if 'openapi' in content.lower() or 'swagger' in content.lower():
                return 'rest'
            elif '__schema' in content or 'query {' in content:
                return 'graphql'
            elif '<wsdl:' in content or 'definitions' in content:
                return 'soap'
            else:
                return 'unknown'

    async def _discover_api_endpoints(self):
        """
        Découvre les endpoints API
        """
        base_url = self.target.rstrip('/')

        for api_type, config in self.api_patterns.items():
            for path_pattern in config['paths']:
                simple_path = path_pattern.replace(r'/', '').replace('?', '').strip('^$')
                if simple_path.startswith('r\''):
                    simple_path = simple_path[2:]

                test_paths = [
                    f"/{simple_path}",
                    f"/api/{simple_path}",
                    f"/v1/{simple_path}",
                    f"/rest/{simple_path}"
                ]

                for test_path in test_paths:
                    test_url = base_url + test_path

                    try:
                        response, status, headers = await self.http.get(test_url)

                        if status != 404:
                            endpoint_info = {
                                'url': test_url,
                                'type': api_type,
                                'status': status,
                                'method': 'GET',
                                'content_type': headers.get('content-type', ''),
                                'detected_by': 'path_discovery'
                            }

                            if 'application/json' in headers.get('content-type', ''):
                                try:
                                    json_data = json.loads(response)
                                    endpoint_info['json_structure'] = self._analyze_json_structure(json_data)
                                except:
                                    pass

                            self.apis[api_type].append(endpoint_info)
                            self.logger.debug(f"Endpoint trouvé: {test_url}")

                    except Exception as e:
                        continue

    def _analyze_json_structure(self, data) -> Dict:
        """
        Analyse la structure d'une réponse JSON
        """
        analysis = {
            'type': type(data).__name__,
            'keys': []
        }

        if isinstance(data, dict):
            analysis['keys'] = list(data.keys())
            if 'data' in data or 'errors' in data:
                analysis['graphql'] = True
        elif isinstance(data, list):
            analysis['length'] = len(data)
            if data and isinstance(data[0], dict):
                analysis['item_keys'] = list(data[0].keys())

        return analysis

    async def _analyze_api_endpoints(self):
        """
        Analyse approfondie des endpoints trouvés
        """
        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if endpoint.get('type') == 'documentation':
                    await self._parse_documentation(endpoint)

    async def _parse_documentation(self, endpoint: Dict):
        """
        Parse un fichier de documentation
        """
        url = endpoint['url']

        try:
            response, status, headers = await self.http.get(url)

            if 'swagger.json' in url or 'openapi.json' in url:
                try:
                    spec = json.loads(response)
                    paths = spec.get('paths', {})
                    for path, methods in paths.items():
                        full_url = urllib.parse.urljoin(self.target, path)
                        self.apis['rest'].append({
                            'url': full_url,
                            'type': 'endpoint',
                            'methods': list(methods.keys()),
                            'source': 'swagger',
                            'documented': True
                        })
                except:
                    pass

            elif url.endswith('.yaml') or url.endswith('.yml'):
                paths = re.findall(r'^\s*/([^:\s]+):', response, re.MULTILINE)
                for path in paths:
                    full_url = urllib.parse.urljoin(self.target, f"/{path}")
                    self.apis['rest'].append({
                        'url': full_url,
                        'type': 'endpoint',
                        'source': 'swagger_yaml',
                        'documented': True
                    })

            elif 'graphql' in url or 'graphiql' in url:
                await self._get_graphql_schema(endpoint)

        except Exception as e:
            self.logger.debug(f"Erreur parsing documentation: {e}")

    async def _get_graphql_schema(self, endpoint: Dict):
        """
        Tente d'obtenir le schéma GraphQL
        """
        url = endpoint['url'].replace('/graphiql', '/graphql').replace('/playground', '/graphql')

        introspection_query = """
        {
        __schema {
        types {
        name
        fields {
        name
        type {
        name
        kind
        }
        }
        }
        queryType {
        fields {
        name
        args {
        name
        type {
        name
        kind
        }
        }
        }
        }
        mutationType {
        fields {
        name
        args {
        name
        type {
        name
        kind
        }
        }
        }
        }
        }
        }
        """

        try:
            data = {'query': introspection_query}
            response, status, headers = await self.http.post(
                url,
                data=json.dumps(data),
                headers={'Content-Type': 'application/json'}
            )

            if status == 200:
                try:
                    schema = json.loads(response)
                    if 'data' in schema and '__schema' in schema['data']:
                        self.apis['graphql'].append({
                            'url': url,
                            'type': 'graphql',
                            'schema': True,
                            'source': 'introspection'
                        })
                except:
                    pass

        except Exception as e:
            self.logger.debug(f"Erreur introspection GraphQL: {e}")

    async def _test_http_methods(self):
        """
        Teste différentes méthodes HTTP sur les endpoints
        """
        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if 'url' in endpoint:
                    url = endpoint['url']

                    for method in self.http_methods:
                        try:
                            if method == 'GET':
                                response, status, headers = await self.http.get(url)
                            elif method == 'POST':
                                response, status, headers = await self.http.post(
                                    url,
                                    data={'test': 'data'}
                                )
                            elif method == 'PUT':
                                response, status, headers = await self.http.put(
                                    url,
                                    data={'update': 'test'}
                                )
                            elif method == 'DELETE':
                                response, status, headers = await self.http.delete(url)
                            elif method == 'PATCH':
                                response, status, headers = await self.http.patch(
                                    url,
                                    data={'patch': 'test'}
                                )
                            elif method == 'OPTIONS':
                                response, status, headers = await self.http.request('OPTIONS', url)
                            elif method == 'HEAD':
                                response, status, headers = await self.http.request('HEAD', url)
                            else:
                                continue

                            if status not in [404, 405]:
                                if 'methods' not in endpoint:
                                    endpoint['methods'] = []
                                if method not in endpoint['methods']:
                                    endpoint['methods'].append(method)

                        except Exception as e:
                            continue

    async def _identify_parameters(self):
        """
        Identifie les paramètres des endpoints
        """
        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if 'url' in endpoint:
                    url = endpoint['url']

                    if '?' in url:
                        params = urllib.parse.parse_qs(url.split('?')[1])
                        if params:
                            endpoint['url_params'] = list(params.keys())

                    test_params = ['id', 'page', 'limit', 'offset', 'sort', 'filter', 'q', 'search']

                    for param in test_params:
                        test_url = f"{url.split('?')[0]}?{param}=1"
                        try:
                            response, status, headers = await self.http.get(test_url)
                            if status != 404:
                                if 'params' not in endpoint:
                                    endpoint['params'] = []
                                if param not in endpoint['params']:
                                    endpoint['params'].append(param)
                        except:
                            continue

    async def _test_authentication(self):
        """
        Teste les exigences d'authentification
        """
        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if 'url' in endpoint and endpoint.get('type') != 'documentation':
                    url = endpoint['url']

                    try:
                        response_no_auth, status_no_auth, _ = await self.http.get(url)

                        headers = {'Authorization': 'Bearer test_token'}
                        response_with_auth, status_with_auth, _ = await self.http.get(url, headers=headers)

                        if status_no_auth == 200 and status_with_auth == 200:
                            endpoint['auth'] = 'none'
                        elif status_no_auth in [401, 403] and status_with_auth == 200:
                            endpoint['auth'] = 'required'
                        elif status_no_auth == 200 and status_with_auth in [401, 403]:
                            endpoint['auth'] = 'weird'

                    except Exception as e:
                        continue

    async def _create_api_vulnerabilities(self):
        """
        Crée les vulnérabilités basées sur les API découvertes
        """
        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if endpoint.get('auth') == 'none' and endpoint.get('type') != 'documentation':
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-API-{len(self.vulnerabilities)+1}",
                        name="API Endpoint Without Authentication",
                        description=f"API endpoint {endpoint['url']} accessible without authentication",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=endpoint['url'],
                        category='api_endpoint',
                        api_type=api_type,
                        evidence=f"Methods: {endpoint.get('methods', [])}",
                        solution="Implement proper authentication for all API endpoints",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if endpoint.get('type') == 'documentation':
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-DOC-{len(self.vulnerabilities)+1}",
                        name="API Documentation Exposed",
                        description=f"API documentation exposed at {endpoint['url']}",
                        severity=Severity.LOW,
                        cvss=3.0,
                        url=endpoint['url'],
                        category='api_documentation',
                        api_type=api_type,
                        evidence=f"Documentation type: {api_type}",
                        solution="Restrict access to API documentation in production",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

        for endpoint in self.apis.get('graphql', []):
            if endpoint.get('schema'):
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-GQL-{len(self.vulnerabilities)+1}",
                    name="GraphQL Introspection Enabled",
                    description=f"GraphQL introspection enabled at {endpoint['url']}",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=endpoint['url'],
                    category='graphql_introspection',
                    evidence="Full schema can be retrieved",
                    solution="Disable introspection in production",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        for api_type, endpoints in self.apis.items():
            for endpoint in endpoints:
                if endpoint.get('methods'):
                    dangerous = [m for m in endpoint['methods'] if m in ['PUT', 'DELETE', 'PATCH']]
                    if dangerous:
                        vuln = Vulnerability(
                            id=f"{self.wstg_id}-METH-{len(self.vulnerabilities)+1}",
                            name="Dangerous HTTP Methods Allowed",
                            description=f"API allows dangerous methods: {dangerous}",
                            severity=Severity.MEDIUM,
                            cvss=5.0,
                            url=endpoint['url'],
                            category='dangerous_methods',
                            methods=dangerous,
                            evidence=f"Allowed methods: {endpoint['methods']}",
                            solution="Disable unnecessary HTTP methods",
                            references=[]
                        )
                        self.vulnerabilities.append(vuln)

    async def _test_unauthenticated_access(self, vuln: Vulnerability) -> bool:
        """
        Teste l'accès sans authentification
        """
        try:
            response, status, headers = await self.http.get(vuln.url)
            return status == 200 and len(response) > 0
        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                "1. Utilisez curl pour tester l'endpoint:",
                f" curl -X GET {vuln.url}",
                "2. Testez avec différentes méthodes:",
                f" curl -X POST {vuln.url} -d '{{\"test\":\"data\"}}' -H 'Content-Type: application/json'",
                "3. Vérifiez l'authentification:",
                f" curl -H 'Authorization: Bearer test' {vuln.url}",
                "4. Pour GraphQL:",
                f" curl -X POST {vuln.url} -d '{{\"query\": \"{{__schema{{types{{name}}}}\"}}'"
            ],
            'tools': f"""
        # Test basique
        curl -v {vuln.url}

        # Test avec différentes méthodes
        curl -X OPTIONS {vuln.url}
        curl -X HEAD {vuln.url}

        # Test JSON
        curl -X POST {vuln.url} \\
        -H 'Content-Type: application/json' \\
        -d '{{"test":"data"}}'

        # GraphQL introspection
        curl -X POST {vuln.url} \\
        -H 'Content-Type: application/json' \\
        -d '{{"query": "{{__schema{{types{{name}}}}}}"}}'
        """
        }
