# modules/apit/apit_01.py
"""
WSTG-APIT-01: Testing GraphQL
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

class WSTG_APIT_01(BaseModule):
    """
    Module de test des API GraphQL
    Détecte les vulnérabilités spécifiques à GraphQL
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing GraphQL"
        self.wstg_id = "WSTG-APIT-01"
        self.description = "Test GraphQL endpoints for vulnerabilities"

        # Endpoints GraphQL courants
        self.graphql_endpoints = [
        '/graphql',
        '/gql',
        '/graph',
        '/query',
        '/api/graphql',
        '/api/gql',
        '/graphiql',
        '/playground'
        ]

        # Requêtes d'introspection
        self.introspection_queries = [
        '''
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
        }
        }
        ''',
        '''
        {
        __schema {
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
        '''
        ]

        # Payloads d'attaque GraphQL
        self.attack_payloads = [
        # Requête profonde (DoS)
        '''
        query {
        __schema {
        types {
        fields {
        type {
        fields {
        type {
        fields {
        type {
        name
        }
        }
        }
        }
        }
        }
        }
        }
        }
        ''',
        # Requête cyclique
        '''
        query {
        user(id: 1) {
        friends {
        user {
        friends {
        user {
        friends {
        name
        }
        }
        }
        }
        }
        }
        }
        ''',
        # Injection dans les arguments
        '''
        query {
        user(id: "1; DROP TABLE users--") {
        name
        }
        }
        '''
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des endpoints GraphQL
        """
        self.logger.info(f" Scan GraphQL sur {self.target}")

        try:
            # 1. Découvrir les endpoints GraphQL
            endpoints = await self._discover_graphql_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints GraphQL trouvés")

            # 2. Tester chaque endpoint
            for endpoint in endpoints:
                await self._test_graphql_endpoint(endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Extraction du schéma complet
        """
        self.logger.info(f" Exploitation GraphQL sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'graphql_introspection':
                # Extraire le schéma complet
                schema = await self._extract_full_schema(vuln)

                if schema:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.5
                    vuln.schema = schema
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _discover_graphql_endpoints(self) -> List[Dict]:
        """
        Découvre les endpoints GraphQL
        """
        endpoints = []

        for endpoint in self.graphql_endpoints:
            url = urllib.parse.urljoin(self.target, endpoint)

            try:
                # Tester avec une requête simple
                test_query = {'query': '{ __typename }'}
                headers = {'Content-Type': 'application/json'}

                response, status, headers_resp = await self.http.post(
                url,
                data=json.dumps(test_query),
                headers=headers
                )

                if status == 200:
                    try:
                        data = json.loads(response)
                        if 'data' in data and '__typename' in data.get('data', {}):
                            endpoints.append({
                            'url': url,
                            'method': 'POST',
                            'supports_introspection': False
                            })
                    except:
                        pass

            except Exception as e:
                continue

        return endpoints

    async def _test_graphql_endpoint(self, endpoint: Dict):
        """
        Teste un endpoint GraphQL
        """
        url = endpoint['url']
        headers = {'Content-Type': 'application/json'}

        # 1. Tester l'introspection
        for i, query in enumerate(self.introspection_queries):
            try:
                data = {'query': query}
                response, status, headers_resp = await self.http.post(
                url,
                data=json.dumps(data),
                headers=headers
                )

                if status == 200:
                    try:
                        result = json.loads(response)
                        if 'data' in result and '__schema' in result['data']:
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-INTRO-{len(self.vulnerabilities)+1}",
                            name="GraphQL Introspection Enabled",
                            description="GraphQL introspection is enabled, exposing the full schema",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=url,
                            category='graphql_introspection',
                            evidence="Introspection query successful",
                            solution="Disable introspection in production",
                            references=[
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL"
                            ]
                            )
                            self.vulnerabilities.append(vuln)
                            endpoint['supports_introspection'] = True
                            break
                    except:
                        pass

            except Exception as e:
                continue

                # 2. Tester les attaques DoS
                for query in self.attack_payloads:
                    try:
                        data = {'query': query}
                        start_time = time.time()
                        response, status, headers_resp = await self.http.post(
                        url,
                        data=json.dumps(data),
                        headers=headers
                        )
                        elapsed = time.time() - start_time

                        if status == 200 and elapsed > 2:
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-DOS-{len(self.vulnerabilities)+1}",
                            name="GraphQL DoS Vulnerability",
                            description="Complex queries cause high response time",
                            severity=Severity.MEDIUM,
                            cvss=6.0,
                            url=url,
                            category='graphql_dos',
                            evidence=f"Query took {elapsed:.2f}s",
                            solution="Implement query depth limiting and rate limiting",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)
                            break

                    except Exception as e:
                        continue

                        # 3. Tester l'injection dans les arguments
                        if endpoint.get('supports_introspection'):
                            await self._test_argument_injection(endpoint)

    async def _test_argument_injection(self, endpoint: Dict):
        """
        Teste les injections dans les arguments GraphQL
        """
        url = endpoint['url']
        headers = {'Content-Type': 'application/json'}

        # Obtenir les champs avec arguments
        schema_query = '''
        {
        __schema {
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
        }
        }
        '''

        try:
            data = {'query': schema_query}
            response, status, headers_resp = await self.http.post(
            url,
            data=json.dumps(data),
            headers=headers
            )

            if status == 200:
                result = json.loads(response)
                fields = result.get('data', {}).get('__schema', {}).get('queryType', {}).get('fields', [])

                injection_payloads = [
                "' OR '1'='1",
                "'; DROP TABLE users--",
                "../../../etc/passwd",
                "<script>alert(1)</script>",
                "1; sleep(5)"
                ]

                for field in fields:
                    field_name = field.get('name')
                    args = field.get('args', [])

                    for arg in args:
                        arg_name = arg.get('name')

                        for payload in injection_payloads:
                            test_query = f'{{ {field_name}({arg_name}: "{payload}") {{ __typename }} }}'
                            data = {'query': test_query}

                            try:
                                response, status, _ = await self.http.post(
                                url,
                                data=json.dumps(data),
                                headers=headers
                                )

                                if 'error' in response.lower() or 'exception' in response.lower():
                                    vuln = Vulnerability(
                                    id=f"{self.wstg_id}-INJ-{len(self.vulnerabilities)+1}",
                                    name="GraphQL Argument Injection",
                                    description=f"Potential injection in {field_name}.{arg_name}",
                                    severity=Severity.HIGH,
                                    cvss=7.5,
                                    url=url,
                                    category='graphql_injection',
                                    field=field_name,
                                    argument=arg_name,
                                    payload=payload[:50],
                                    evidence="Error message indicates injection",
                                    solution="Validate and sanitize all arguments",
                                    references=[]
                                    )
                                    self.vulnerabilities.append(vuln)
                                    break

                            except Exception as e:
                                continue

        except Exception as e:
            pass

    async def _extract_full_schema(self, vuln: Vulnerability) -> Optional[Dict]:
        """
        Extrait le schéma GraphQL complet
        """
        url = vuln.url
        headers = {'Content-Type': 'application/json'}

        schema_query = '''
        {
        __schema {
        types {
        name
        kind
        description
        fields {
        name
        type {
        name
        kind
        }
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
        '''

        try:
            data = {'query': schema_query}
            response, status, headers_resp = await self.http.post(
            url,
            data=json.dumps(data),
            headers=headers
            )

            if status == 200:
                return json.loads(response)
        except:
            pass

        return None

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - GraphQL",
        'steps': [
        f"1. Accédez à l'endpoint: {vuln.url}",
        "2. Essayez une requête d'introspection:",
        " {__schema{types{name}}}",
        "3. Utilisez GraphiQL ou Altair pour explorer",
        "4. Testez des requêtes profondes",
        "5. Vérifiez la présence de champs sensibles"
        ],
        'tools': f"""
        # Test d'introspection
        curl -X POST -H "Content-Type: application/json" \\
        -d '{{"query":"{{__schema{{types{{name}}}}}}"}}' \\
        {vuln.url}

        # Test de requête profonde
        curl -X POST -H "Content-Type: application/json" \\
        -d '{{"query":"query{{__schema{{types{{fields{{name}}}}}}}}"}}' \\
        {vuln.url}

        # GraphQL Playground (outil en ligne)
        https://www.graphqlbin.com/
        """
        }