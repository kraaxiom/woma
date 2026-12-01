# modules/athz/athz_04.py
"""
WSTG-ATHZ-04: Testing for Insecure Direct Object References (IDOR)
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import json
import base64

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHZ_04(BaseModule):
    """
    Module de test des IDOR (Insecure Direct Object References)
    Détecte les références directes non sécurisées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Insecure Direct Object References (IDOR)"
        self.wstg_id = "WSTG-ATHZ-04"
        self.description = "Test for IDOR vulnerabilities"

        # Types d'identifiants
        self.identifier_types = {
        'numeric': [1, 2, 3, 4, 5, 10, 100, 1000, 10000],
        'uuid': [
        '123e4567-e89b-12d3-a456-426614174000',
        '123e4567-e89b-12d3-a456-426614174001',
        '123e4567-e89b-12d3-a456-426614174002'
        ],
        'hash': [
        'a1b2c3d4e5f6g7h8i9j0',
        'b2c3d4e5f6g7h8i9j0a1',
        'c3d4e5f6g7h8i9j0a1b2'
        ],
        'base64': [
        base64.b64encode(b'1').decode(),
        base64.b64encode(b'2').decode(),
        base64.b64encode(b'3').decode()
        ]
        }

        # Endpoints courants avec IDOR potentiel
        self.idor_endpoints = [
        # Utilisateurs
        '/user/{}',
        '/users/{}',
        '/profile?id={}',
        '/account/{}',
        '/api/user/{}',

        # Documents
        '/document/{}',
        '/file/{}',
        '/download?id={}',
        '/attachment/{}',
        '/media/{}',

        # Commandes
        '/order/{}',
        '/invoice/{}',
        '/transaction/{}',
        '/receipt/{}',

        # Messages
        '/message/{}',
        '/chat/{}',
        '/conversation/{}',

        # Articles
        '/post/{}',
        '/article/{}',
        '/blog/{}',
        '/news/{}'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des IDOR
        """
        self.logger.info(f" Scan IDOR sur {self.target}")

        try:
            # 1. Découvrir les endpoints avec paramètres
            endpoints = await self._discover_endpoints()
            self.logger.info(f" {len(endpoints)} endpoints trouvés")

            # 2. Tester chaque endpoint pour les IDOR
            for endpoint in endpoints:
                await self._test_idor(endpoint)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Extraction de données via IDOR
        """
        self.logger.info(f" Exploitation IDOR sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'idor_vulnerable':
                # Tenter d'extraire plusieurs objets
                extracted = await self._extract_multiple_objects(vuln)

                if extracted:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.extracted_objects = extracted
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _discover_endpoints(self) -> List[Dict]:
        """
        Découvre les endpoints potentiellement vulnérables
        """
        endpoints = []

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # Chercher des liens avec paramètres
            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                if '?' in link:
                    # Extraire les paramètres
                    path, query = link.split('?', 1)
                    params = urllib.parse.parse_qs(query)

                    for param, values in params.items():
                        if values:
                            endpoints.append({
                            'url': urllib.parse.urljoin(self.target, path),
                            'parameter': param,
                            'value': values[0],
                            'type': self._guess_identifier_type(values[0])
                            })

            # Ajouter les endpoints prédéfinis
            for template in self.idor_endpoints:
                # Tester avec une valeur de base
                test_url = urllib.parse.urljoin(
                self.target,
                template.format(1)
                )

                try:
                    response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)
                    if status != 404:
                        endpoints.append({
                        'url': test_url.split('?')[0].split('1')[0],
                        'parameter': self._extract_param_name(template),
                        'template': template,
                        'type': 'discovered'
                        })
                except:
                    continue

        except Exception as e:
            self.logger.debug(f"Erreur découverte endpoints: {e}")

        return endpoints

    def _guess_identifier_type(self, value: str) -> str:
        """
        Devine le type d'identifiant
        """
        if value.isdigit():
            return 'numeric'
        elif re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', value, re.I):
            return 'uuid'
        elif re.match(r'^[A-Za-z0-9+/=]+$', value):
            return 'base64'
        elif re.match(r'^[a-f0-9]{32,}$', value):
            return 'hash'
        else:
            return 'unknown'

    def _extract_param_name(self, template: str) -> str:
        """
        Extrait le nom du paramètre d'un template
        """
        if '?id=' in template:
            return 'id'
        elif '?user=' in template:
            return 'user'
        else:
            # Extraire entre {} et ?
            match = re.search(r'[?&]([^=]+)=', template)
            if match:
                return match.group(1)
        return 'id'

    async def _test_idor(self, endpoint: Dict):
        """
        Teste un endpoint pour les IDOR
        """
        base_url = endpoint['url']
        param = endpoint['parameter']
        id_type = endpoint.get('type', 'numeric')

        # Choisir les identifiants de test
        test_ids = self.identifier_types.get(id_type, [1, 2, 3])

        # Simuler une session utilisateur (utilisateur 1)
        user_session = {'session': 'user_1_session'}

        # Obtenir la réponse pour l'utilisateur 1 (référence)
        try:
            if '?' in base_url:
                ref_url = f"{base_url}&{param}=1"
            else:
                ref_url = f"{base_url}?{param}=1"

            ref_response, ref_status, _ = await asyncio.wait_for(self.http.get(
            ref_url,
            cookies=user_session
            ), timeout=5)
        except:
            return

        # Tester d'autres identifiants
        for test_id in test_ids:
            if str(test_id) == '1':
                continue # Déjà testé

            try:
                if '?' in base_url:
                    test_url = f"{base_url}&{param}={test_id}"
                else:
                    test_url = f"{base_url}?{param}={test_id}"

                test_response, test_status, _ = await asyncio.wait_for(self.http.get(
                test_url,
                cookies=user_session
                ), timeout=5)

                # Analyser les différences
                if self._is_different_data(ref_response, test_response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-IDOR-{len(self.vulnerabilities)+1}",
                    name="Insecure Direct Object Reference (IDOR)",
                    description=f"Access to object {test_id} via parameter {param}",
                    severity=Severity.HIGH,
                    cvss=8.0,
                    url=test_url,
                    category='idor_vulnerable',
                    parameter=param,
                    object_id=test_id,
                    evidence=f"Accessed object {test_id} successfully",
                    solution="Implement access controls on object references",
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    def _is_different_data(self, response1: str, response2: str) -> bool:
        """
        Vérifie si deux réponses contiennent des données différentes
        """
        if len(response1) != len(response2):
            return True

        # Compter les différences significatives
        diff_count = 0
        min_length = min(len(response1), len(response2))

        for i in range(0, min_length, 100): # Échantillonnage
            if response1[i:i+100] != response2[i:i+100]:
                diff_count += 1

        return diff_count > 2

    async def _extract_multiple_objects(self, vuln: Vulnerability) -> List[Dict]:
        """
        Tente d'extraire plusieurs objets via IDOR
        """
        extracted = []
        url = vuln.url
        param = vuln.parameter

        for i in range(1, 11): # Tester IDs 1-10
            try:
                if '?' in url:
                    test_url = f"{url}&{param}={i}"
                else:
                    test_url = f"{url}?{param}={i}"

                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                if status == 200:
                    extracted.append({
                    'id': i,
                    'data': response[:200] # Premier 200 chars
                    })

            except Exception as e:
                continue

        return extracted

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Connectez-vous avec un compte utilisateur",
        f"2. Accédez à votre ressource: {vuln.url.replace('ID', '1')}",
        "3. Notez le contenu",
        f"4. Modifiez l'ID pour celui d'un autre utilisateur: {vuln.url}",
        "5. Si vous voyez les données d'un autre utilisateur, IDOR confirmé",
        "6. Testez plusieurs IDs: 2, 3, 4, 5, etc."
        ],
        'tools': f"""
        # Test avec différents IDs
        for id in 2 3 4 5 10 100; do
        curl -b "session=user_session" "{vuln.url.split('=')[0]}=$id"
        done

        # Test séquentiel
        seq 1 100 | while read id; do
        curl -s -b "session=user_session" "{vuln.url.split('=')[0]}=$id" | grep -q "user data" && echo "Found: $id"
        done

        # Test avec encodage
        curl -b "session=user_session" "{vuln.url.split('=')[0]}={base64.b64encode(b'2').decode()}"
        """
        }
