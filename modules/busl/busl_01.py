# modules/busl/busl_01.py
"""
WSTG-BUSL-01: Test Business Logic Data Validation
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_BUSL_01(BaseModule):
    """
    Module de test de la validation des données métier
    Détecte les failles dans les règles métier (quantités négatives, prix modifiés, etc.)
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Business Logic Data Validation"
        self.wstg_id = "WSTG-BUSL-01"
        self.description = "Test business logic data validation flaws"

        # Endpoints métier courants
        self.business_endpoints = [
        # E-commerce
        '/cart/add',
        '/cart/update',
        '/cart/remove',
        '/checkout',
        '/order',
        '/payment',
        '/coupon',
        '/discount',

        # Comptes
        '/transfer',
        '/withdraw',
        '/deposit',
        '/balance',
        '/transaction',

        # Formulaires
        '/submit',
        '/save',
        '/update',
        '/create',
        '/edit',

        # API
        '/api/order',
        '/api/cart',
        '/api/payment'
        ]

        # Tests de validation métier
        self.business_tests = [
        {
        'name': 'Negative quantity',
        'field': 'quantity',
        'values': ['-1', '-5', '-999'],
        'expected': 'reject'
        },
        {
        'name': 'Zero quantity',
        'field': 'quantity',
        'values': ['0'],
        'expected': 'reject'
        },
        {
        'name': 'Excessive quantity',
        'field': 'quantity',
        'values': ['999999', '1000000', '10000000'],
        'expected': 'reject'
        },
        {
        'name': 'Negative price',
        'field': 'price',
        'values': ['-10.00', '-100.00'],
        'expected': 'reject'
        },
        {
        'name': 'Zero price',
        'field': 'price',
        'values': ['0.00'],
        'expected': 'reject'
        },
        {
        'name': 'Excessive price',
        'field': 'price',
        'values': ['999999.99', '1000000.00'],
        'expected': 'reject'
        },
        {
        'name': 'Invalid discount',
        'field': 'discount',
        'values': ['110', '200', '-10'],
        'expected': 'reject'
        },
        {
        'name': 'Date manipulation',
        'field': 'date',
        'values': ['2020-01-01', '2030-01-01', '0000-00-00'],
        'expected': 'reject'
        },
        {
        'name': 'ID manipulation',
        'field': 'id',
        'values': ['0', '-1', '999999'],
        'expected': 'reject'
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la validation des données métier
        """
        self.logger.info(f" Scan Business Logic Data Validation sur {self.target}")

        try:
            # 1. Découvrir les endpoints métier
            endpoints = await self._discover_business_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints métier trouvés")

            # 2. Tester chaque endpoint
            for endpoint in endpoints:
                await self._test_business_validation(endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement des règles métier
        """
        self.logger.info(f" Exploitation Business Logic sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'business_logic_flaw':
                # Tenter d'exploiter la faille
                exploited = await self._attempt_business_exploit(vuln)

                if exploited:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _discover_business_endpoints(self) -> List[Dict]:
        """
        Découvre les endpoints métier
        """
        endpoints = []

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # Chercher des formulaires
            forms = self._extract_forms(response)

            for form in forms:
                action = form['action']
                method = form['method']

                # Vérifier si l'action correspond à un endpoint métier
                for business_path in self.business_endpoints:
                    if business_path in action:
                        endpoints.append({
                        'url': action,
                        'method': method,
                        'fields': form['fields'],
                        'type': 'form'
                        })
                        break

            # Chercher des liens API
            links = re.findall(r'href=["\']([^"\']+)["\']', response)
            for link in links:
                for business_path in self.business_endpoints:
                    if business_path in link:
                        full_url = urllib.parse.urljoin(self.target, link)
                        endpoints.append({
                        'url': full_url,
                        'method': 'GET',
                        'type': 'api',
                        'from_link': True
                        })
                        break

        except Exception as e:
            self.logger.debug(f"Erreur découverte endpoints: {e}")

        return endpoints

    async def _test_business_validation(self, endpoint: Dict):
        """
        Teste la validation métier sur un endpoint
        """
        url = endpoint['url']
        method = endpoint['method']
        fields = endpoint.get('fields', [])

        # Si on a des champs, tester chaque test métier
        for test in self.business_tests:
            field_name = test['field']

            # Vérifier si le champ existe dans le formulaire
            field_exists = any(field_name in f.get('name', '') for f in fields)

            if field_exists or not fields: # Tester même sans champ connu
                for test_value in test['values']:
                    # Construire les données
                    data = {}
                    for field in fields:
                        data[field['name']] = test_value if field['name'] == field_name else 'test'

                    try:
                        if method == 'POST':
                            response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
                        else:
                            response, status, headers = await asyncio.wait_for(self.http.get(url, params=data), timeout=5)

                        # Analyser la réponse
                        if self._is_value_accepted(response, test_value, test['expected']):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-{test['name']}-{len(self.vulnerabilities)+1}",
                            name=f"Business Logic Flaw: {test['name']}",
                            description=f"Endpoint accepts {test['field']}={test_value} which should be rejected",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=url,
                            category='business_logic_flaw',
                            field=test['field'],
                            value=test_value,
                            evidence=f"Value '{test_value}' was accepted",
                            solution=self._get_business_solution(test),
                            references=[
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation"
                            ]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    def _is_value_accepted(self, response: str, test_value: str, expected: str) -> bool:
        """
        Détermine si une valeur a été acceptée
        """
        # Indicateurs de rejet
        rejection_indicators = [
        'invalid', 'error', 'not allowed', 'cannot be', 'must be',
        'rejected', 'failed', 'incorrect', 'wrong', 'invalid value'
        ]

        # Indicateurs de succès
        success_indicators = [
        'success', 'added', 'updated', 'created', 'completed',
        'ok', 'thank you', 'confirmed', 'accepted'
        ]

        response_lower = response.lower()

        if expected == 'reject':
            # La valeur devrait être rejetée
            for indicator in rejection_indicators:
                if indicator in response_lower:
                    return False # Rejetée correctement
            # Si pas d'indicateur de rejet, peut-être acceptée
            for indicator in success_indicators:
                if indicator in response_lower:
                    return True # Acceptée (vulnérabilité)

        return False

    async def _attempt_business_exploit(self, vuln: Vulnerability) -> bool:
        """
        Tente d'exploiter une faille métier
        """
        # Simulation
        return False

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

    def _get_business_solution(self, test: Dict) -> str:
        """
        Retourne la solution pour un test spécifique
        """
        solutions = {
        'Negative quantity': """
        Pour les quantités:
        - Valider que la quantité est > 0
        - Implémenter des limites supérieures raisonnables
        - Vérifier côté serveur, pas seulement côté client
        """,
        'Negative price': """
        Pour les prix:
        - Valider que le prix est > 0
        - Ne pas accepter de prix modifiés depuis le client
        - Calculer les totaux côté serveur
        """,
        'Invalid discount': """
        Pour les remises:
        - Valider que le pourcentage est entre 0 et 100
        - Vérifier que la remise est autorisée pour l'utilisateur
        - Calculer la remise côté serveur
        """
        }

        return solutions.get(test['name'], "Valider toutes les entrées côté serveur avec des règles métier strictes")

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à l'endpoint: {vuln.url}",
        f"2. Essayez de soumettre {vuln.field} = {vuln.value}",
        "3. Observez la réponse",
        "4. Vérifiez si l'opération est acceptée",
        "5. Si oui, la validation métier est défaillante"
        ],
        'tools': f"""
        # Test avec curl
        curl -X POST -d "{vuln.field}={vuln.value}" {vuln.url}

        # Vérifier la réponse
        curl -I {vuln.url}
        """
        }
