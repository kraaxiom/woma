# modules/busl/busl_05.py
"""
WSTG-BUSL-05: Test Number of Times a Function Can Be Used Limits
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import time
import asyncio
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_BUSL_05(BaseModule):
    """
    Module de test des limites d'utilisation des fonctions
    Détecte les dépassements de quotas, coupons, votes, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Number of Times a Function Can Be Used Limits"
        self.wstg_id = "WSTG-BUSL-05"
        self.description = "Test function usage limits and quotas"

        # Fonctions limitées
        self.limited_functions = [
        '/coupon/redeem',
        '/voucher/apply',
        '/vote',
        '/rate',
        '/review/submit',
        '/api/rate',
        '/like',
        '/favorite',
        '/download',
        '/api/trial',
        '/signup',
        '/register',
        '/password/reset',
        '/email/verify'
        ]

        # Tests de contournement
        self.bypass_tests = [
        {
        'name': 'IP rotation',
        'test': self._test_ip_rotation
        },
        {
        'name': 'Cookie clearing',
        'test': self._test_cookie_clearing
        },
        {
        'name': 'User agent change',
        'test': self._test_user_agent_change
        },
        {
        'name': 'Parameter manipulation',
        'test': self._test_parameter_manipulation
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des limites d'utilisation
        """
        self.logger.info(f" Scan Function Usage Limits sur {self.target}")

        try:
            # 1. Trouver les fonctions limitées
            endpoints = await self._find_limited_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints potentiellement limités trouvés")

            # 2. Tester chaque endpoint
            for endpoint in endpoints:
                await self._test_usage_limits(endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement des limites
        """
        self.logger.info(f" Exploitation Function Usage Limits sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'limit_bypass':
                # Tenter de contourner la limite
                bypassed = await self._attempt_limit_bypass(vuln)

                if bypassed:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_limited_endpoints(self) -> List[Dict]:
        """
        Trouve les endpoints potentiellement limités
        """
        endpoints = []

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            import re
            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                for limited in self.limited_functions:
                    if limited in link:
                        full_url = urllib.parse.urljoin(self.target, link)
                        endpoints.append({
                        'url': full_url,
                        'function': limited,
                        'type': 'link'
                        })

            # Chercher des formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for limited in self.limited_functions:
                    if limited in form['action']:
                        endpoints.append({
                        'url': form['action'],
                        'function': limited,
                        'method': form['method'],
                        'fields': form['fields'],
                        'type': 'form'
                        })

        except Exception as e:
            self.logger.debug(f"Erreur recherche endpoints: {e}")

        return endpoints

    async def _test_usage_limits(self, endpoint: Dict):
        """
        Teste les limites d'utilisation d'un endpoint
        """
        url = endpoint['url']
        method = endpoint.get('method', 'GET')
        data = self._generate_test_data(endpoint)

        # Effectuer plusieurs appels
        responses = []
        for i in range(10):
            try:
                if method == 'POST':
                    response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
                else:
                    response, status, headers = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

                responses.append({
                'attempt': i+1,
                'status': status,
                'success': self._is_successful(response)
                })

                await asyncio.sleep(0.1)

            except Exception as e:
                continue

        # Analyser les limites
        successful = [r for r in responses if r['success']]

        if len(successful) == len(responses):
            # Pas de limite détectée
            vuln = Vulnerability(
            id=f"{self.wstg_id}-NOLIMIT-{len(self.vulnerabilities)+1}",
            name="Missing Usage Limit",
            description=f"Function {endpoint['function']} can be called unlimited times",
            severity=Severity.HIGH,
            cvss=7.5,
            url=url,
            category='limit_bypass',
            function=endpoint['function'],
            evidence=f"Successfully called {len(responses)} times without limit",
            solution="Implement rate limiting and usage quotas",
            references=[]
            )
            self.vulnerabilities.append(vuln)

        elif len(successful) > 0 and len(successful) < len(responses):
            # Limite détectée, tester les contournements
            for bypass_test in self.bypass_tests:
                await bypass_test['test'](endpoint, len(successful))

    def _is_successful(self, response: str) -> bool:
        """
        Détermine si une réponse indique un succès
        """
        success_indicators = ['success', 'added', 'confirmed', 'thank you', 'voted']
        error_indicators = ['limit', 'exceeded', 'already', 'not allowed', 'cannot']

        response_lower = response.lower()

        for indicator in error_indicators:
            if indicator in response_lower:
                return False

        for indicator in success_indicators:
            if indicator in response_lower:
                return True

        return False

    async def _test_ip_rotation(self, endpoint: Dict, limit: int):
        """
        Teste le contournement par rotation d'IP
        """
        url = endpoint['url']
        method = endpoint.get('method', 'GET')
        data = self._generate_test_data(endpoint)

        ips = ['1.2.3.4', '5.6.7.8', '9.10.11.12', '13.14.15.16']

        for ip in ips:
            headers = {'X-Forwarded-For': ip}
            try:
                if method == 'POST':
                    response, status, _ = await asyncio.wait_for(self.http.post(url, data=data, headers=headers), timeout=5)
                else:
                    response, status, _ = await asyncio.wait_for(self.http.get(url, params=data, headers=headers), timeout=5)

                if self._is_successful(response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-IP-{len(self.vulnerabilities)+1}",
                    name="Usage Limit Bypass via IP Rotation",
                    description=f"Function {endpoint['function']} can be reused with different IPs",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=url,
                    category='limit_bypass',
                    function=endpoint['function'],
                    evidence=f"Success with IP {ip} after limit reached",
                    solution="Track usage by user account, not by IP",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _test_cookie_clearing(self, endpoint: Dict, limit: int):
        """
        Teste le contournement par effacement des cookies
        """
        url = endpoint['url']
        method = endpoint.get('method', 'GET')
        data = self._generate_test_data(endpoint)

        # Effacer les cookies
        try:
            if method == 'POST':
                response, status, _ = await asyncio.wait_for(self.http.post(url, data=data, cookies={}), timeout=5)
            else:
                response, status, _ = await asyncio.wait_for(self.http.get(url, params=data, cookies={}), timeout=5)

            if self._is_successful(response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-COOKIE-{len(self.vulnerabilities)+1}",
                name="Usage Limit Bypass via Cookie Clearing",
                description=f"Function {endpoint['function']} resets with new session",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=url,
                category='limit_bypass',
                function=endpoint['function'],
                evidence="Success after clearing cookies",
                solution="Track usage server-side, not in cookies",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_user_agent_change(self, endpoint: Dict, limit: int):
        """
        Teste le contournement par changement de User-Agent
        """
        url = endpoint['url']
        method = endpoint.get('method', 'GET')
        data = self._generate_test_data(endpoint)

        uas = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X) AppleWebKit/605.1.15',
        'curl/7.68.0'
        ]

        for ua in uas:
            headers = {'User-Agent': ua}
            try:
                if method == 'POST':
                    response, status, _ = await asyncio.wait_for(self.http.post(url, data=data, headers=headers), timeout=5)
                else:
                    response, status, _ = await asyncio.wait_for(self.http.get(url, params=data, headers=headers), timeout=5)

                if self._is_successful(response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-UA-{len(self.vulnerabilities)+1}",
                    name="Usage Limit Bypass via User-Agent Change",
                    description=f"Function {endpoint['function']} can be reused with different User-Agent",
                    severity=Severity.LOW,
                    cvss=3.0,
                    url=url,
                    category='limit_bypass',
                    function=endpoint['function'],
                    evidence=f"Success with UA: {ua[:50]}...",
                    solution="Implement proper server-side tracking",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _test_parameter_manipulation(self, endpoint: Dict, limit: int):
        """
        Teste le contournement par manipulation des paramètres
        """
        url = endpoint['url']
        method = endpoint.get('method', 'GET')
        data = self._generate_test_data(endpoint)

        # Modifier légèrement les données
        modified_data = data.copy()
        for key in modified_data:
            if key in ['id', 'user_id', 'email', 'username']:
                modified_data[key] = modified_data[key] + 'x'

        try:
            if method == 'POST':
                response, status, _ = await asyncio.wait_for(self.http.post(url, data=modified_data), timeout=5)
            else:
                response, status, _ = await asyncio.wait_for(self.http.get(url, params=modified_data), timeout=5)

            if self._is_successful(response):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-PARAM-{len(self.vulnerabilities)+1}",
                name="Usage Limit Bypass via Parameter Manipulation",
                description=f"Function {endpoint['function']} can be reused with modified parameters",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=url,
                category='limit_bypass',
                function=endpoint['function'],
                evidence=f"Success with modified parameters",
                solution="Track usage by user identity, not by request parameters",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    def _generate_test_data(self, endpoint: Dict) -> Dict:
        """
        Génère des données de test
        """
        data = {}

        if 'fields' in endpoint:
            for field in endpoint['fields']:
                field_name = field['name']

                if 'code' in field_name.lower() or 'coupon' in field_name.lower():
                    data[field_name] = 'TEST123'
                elif 'id' in field_name.lower():
                    data[field_name] = '1'
                elif 'vote' in field_name.lower():
                    data[field_name] = '1'
                elif 'rate' in field_name.lower():
                    data[field_name] = '5'
                else:
                    data[field_name] = 'test'

        return data

    async def _attempt_limit_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente de contourner une limite
        """
        # Simulation
        return False

    def _extract_forms(self, html: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
        import re
        forms = []

        form_pattern = r'<form.*?</form>'
        input_pattern = r'<input.*?>'

        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)

            fields = []
            for input_html in re.findall(input_pattern, form_html, re.IGNORECASE):
                name_match = re.search(r'name=["\'](.*?)["\']', input_html, re.IGNORECASE)
                type_match = re.search(r'type=["\'](.*?)["\']', input_html, re.IGNORECASE)

                if name_match:
                    fields.append({
                    'name': name_match.group(1),
                    'type': type_match.group(1) if type_match else 'text'
                    })

            forms.append({
            'action': action_match.group(1) if action_match else self.target,
            'method': method_match.group(1).upper() if method_match else 'GET',
            'fields': fields
            })

        return forms

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à la fonction: {vuln.url}",
        "2. Utilisez-la plusieurs fois",
        "3. Notez à partir de combien d'utilisations elle est bloquée",
        "4. Changez d'IP (VPN/proxy)",
        "5. Réessayez",
        "6. Si vous pouvez réutiliser, la limite est contournable"
        ],
        'tools': f"""
# Script de test simple
for i in 1 2 3 4 5; do
        curl -X POST {vuln.url}
done

# Test avec IP différente
curl -H "X-Forwarded-For: 1.2.3.4" {vuln.url}

# Test avec nouveau cookie
curl -b "session=new" {vuln.url}
        """
        }
