# modules/busl/busl_02.py
"""
WSTG-BUSL-02: Test Ability to Forge Requests
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import hashlib
import time

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_BUSL_02(BaseModule):
    """
    Module de test de la falsification de requêtes
    Détecte si les requêtes peuvent être rejouées ou modifiées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Ability to Forge Requests"
        self.wstg_id = "WSTG-BUSL-02"
        self.description = "Test if requests can be forged, replayed, or modified"

        # Endpoints sensibles
        self.sensitive_endpoints = [
        '/payment',
        '/transfer',
        '/order',
        '/checkout',
        '/api/payment',
        '/api/order',
        '/api/transfer',
        '/transaction',
        '/purchase',
        '/buy'
        ]

        # Types de falsification
        self.forge_tests = [
        {
        'name': 'Request replay',
        'test': self._test_request_replay
        },
        {
        'name': 'Parameter modification',
        'test': self._test_parameter_modification
        },
        {
        'name': 'Missing nonce',
        'test': self._test_missing_nonce
        },
        {
        'name': 'Timestamp manipulation',
        'test': self._test_timestamp_manipulation
        },
        {
        'name': 'Signature bypass',
        'test': self._test_signature_bypass
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de falsification de requêtes
        """
        self.logger.info(f" Scan Request Forging sur {self.target}")

        try:
            # 1. Trouver les endpoints sensibles
            endpoints = await self._find_sensitive_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints sensibles trouvés")

            # 2. Tester chaque endpoint
            for endpoint in endpoints:
                for forge_test in self.forge_tests:
                    await forge_test['test'](endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Falsification avancée
        """
        self.logger.info(f" Exploitation Request Forging sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'request_forge':
                # Tenter une falsification avancée
                forged = await self._attempt_advanced_forge(vuln)

                if forged:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_sensitive_endpoints(self) -> List[Dict]:
        """
        Trouve les endpoints sensibles
        """
        endpoints = []

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                for sensitive in self.sensitive_endpoints:
                    if sensitive in link:
                        full_url = urllib.parse.urljoin(self.target, link)
                        endpoints.append({
                        'url': full_url,
                        'method': 'GET',
                        'type': 'link'
                        })

            # Chercher des formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for sensitive in self.sensitive_endpoints:
                    if sensitive in form['action']:
                        endpoints.append({
                        'url': form['action'],
                        'method': form['method'],
                        'fields': form['fields'],
                        'type': 'form'
                        })

        except Exception as e:
            self.logger.debug(f"Erreur recherche endpoints: {e}")

        return endpoints

    async def _test_request_replay(self, endpoint: Dict):
        """
        Teste si une requête peut être rejouée
        """
        url = endpoint['url']
        method = endpoint['method']

        # Capturer une requête
        data = self._generate_test_data(endpoint)

        try:
            # Première requête
            if method == 'POST':
                response1, status1, headers1 = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                response1, status1, headers1 = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

            # Attendre un peu
            await asyncio.sleep(2)

            # Rejouer la même requête
            if method == 'POST':
                response2, status2, headers2 = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                response2, status2, headers2 = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

            # Vérifier si la requête a été acceptée une deuxième fois
            if status2 == status1 and status2 in [200, 201, 202]:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-REPLAY-{len(self.vulnerabilities)+1}",
                name="Request Replay Vulnerability",
                description=f"Requests to {url} can be replayed",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='request_forge',
                forge_type='replay',
                evidence=f"Same request accepted twice",
                solution="Implement nonce or timestamp-based protection",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur test replay: {e}")

    async def _test_parameter_modification(self, endpoint: Dict):
        """
        Teste si les paramètres peuvent être modifiés
        """
        url = endpoint['url']
        method = endpoint['method']
        fields = endpoint.get('fields', [])

        if not fields:
            return

        # Modifier chaque champ
        for field in fields:
            field_name = field['name']

            # Générer des modifications
            modifications = [
            ('price', '0.01'),
            ('amount', '999999'),
            ('quantity', '100'),
            ('id', '12345'),
            ('user_id', '2'),
            ('role', 'admin')
            ]

            for mod_field, mod_value in modifications:
                if mod_field in field_name.lower():
                    data = self._generate_test_data(endpoint)
                    data[field_name] = mod_value

                    try:
                        if method == 'POST':
                            response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
                        else:
                            response, status, headers = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

                        if status in [200, 201, 202]:
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-MOD-{len(self.vulnerabilities)+1}",
                            name="Parameter Modification Vulnerability",
                            description=f"Parameter '{field_name}' can be modified to '{mod_value}'",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=url,
                            category='request_forge',
                            forge_type='parameter_mod',
                            parameter=field_name,
                            value=mod_value,
                            evidence=f"Modified parameter accepted",
                            solution="Validate all parameters server-side",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    async def _test_missing_nonce(self, endpoint: Dict):
        """
        Teste l'absence de nonce
        """
        url = endpoint['url']

        data = self._generate_test_data(endpoint)

        # Vérifier si un nonce est présent
        has_nonce = False
        for key in data.keys():
            if 'nonce' in key.lower() or 'token' in key.lower() or 'csrf' in key.lower():
                has_nonce = True
                break

        if not has_nonce:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-NONCE-{len(self.vulnerabilities)+1}",
            name="Missing Request Nonce",
            description=f"Request to {url} lacks nonce/CSRF protection",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=url,
            category='request_forge',
            forge_type='missing_nonce',
            evidence="No nonce or CSRF token found",
            solution="Implement anti-replay nonces",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_timestamp_manipulation(self, endpoint: Dict):
        """
        Teste la manipulation de timestamp
        """
        url = endpoint['url']
        method = endpoint['method']

        data = self._generate_test_data(endpoint)

        # Ajouter un timestamp si pas présent
        data['timestamp'] = str(int(time.time()))

        try:
            # Requête avec timestamp normal
            if method == 'POST':
                response1, status1, _ = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                response1, status1, _ = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

            # Modifier le timestamp (futur)
            data['timestamp'] = str(int(time.time()) + 3600)

            if method == 'POST':
                response2, status2, _ = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                response2, status2, _ = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

            # Si accepté, vulnérabilité
            if status2 == status1 and status2 in [200, 201, 202]:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-TIME-{len(self.vulnerabilities)+1}",
                name="Timestamp Manipulation Vulnerability",
                description=f"Request accepts manipulated timestamps",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=url,
                category='request_forge',
                forge_type='timestamp',
                evidence="Future timestamp accepted",
                solution="Validate timestamp range server-side",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur test timestamp: {e}")

    async def _test_signature_bypass(self, endpoint: Dict):
        """
        Teste le contournement de signature
        """
        url = endpoint['url']
        method = endpoint['method']

        data = self._generate_test_data(endpoint)

        # Chercher une signature
        signature_field = None
        for key in data.keys():
            if 'sign' in key.lower() or 'hash' in key.lower() or 'mac' in key.lower():
                signature_field = key
                break

        if signature_field:
            # Modifier la signature
            data[signature_field] = 'invalid_signature'

            try:
                if method == 'POST':
                    response, status, _ = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
                else:
                    response, status, _ = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

                if status in [200, 201, 202]:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-SIG-{len(self.vulnerabilities)+1}",
                    name="Signature Bypass Vulnerability",
                    description=f"Request accepts invalid signature",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=url,
                    category='request_forge',
                    forge_type='signature',
                    evidence="Invalid signature accepted",
                    solution="Validate signatures properly server-side",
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

                if 'password' in field_name.lower():
                    data[field_name] = 'test123'
                elif 'email' in field_name.lower():
                    data[field_name] = 'test@example.com'
                elif 'name' in field_name.lower():
                    data[field_name] = 'Test User'
                elif 'quant' in field_name.lower():
                    data[field_name] = '1'
                elif 'price' in field_name.lower():
                    data[field_name] = '10.00'
                elif 'id' in field_name.lower():
                    data[field_name] = '1'
                else:
                    data[field_name] = 'test'

        return data

    def _extract_forms(self, html: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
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

    async def _attempt_advanced_forge(self, vuln: Vulnerability) -> bool:
        """
        Tente une falsification avancée
        """
        # Simulation
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Capturez une requête vers {vuln.url} avec Burp Suite",
        "2. Envoyez-la à Repeater",
        "3. Modifiez les paramètres (prix, quantité, ID)",
        "4. Renvoyez la requête",
        "5. Si la modification est acceptée, la requête est falsifiable",
        "6. Testez le rejeu: renvoyez la même requête plusieurs fois"
        ],
        'tools': f"""
# Rejeu de requête
curl -X POST -d "amount=10" {vuln.url}
curl -X POST -d "amount=10" {vuln.url} # deuxième fois

# Modification de paramètre
curl -X POST -d "amount=999999" {vuln.url}

# Test sans nonce
curl -X POST {vuln.url}
        """
        }
