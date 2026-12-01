# modules/athn/athn_10.py
"""
WSTG-ATHN-10: Testing for Weaker Authentication in Alternative Channel
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHN_10(BaseModule):
    """
    Module de test des canaux alternatifs d'authentification
    Vérifie les API mobiles, applications natives, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Weaker Authentication in Alternative Channel"
        self.wstg_id = "WSTG-ATHN-10"
        self.description = "Test mobile APIs and alternative channels for weaker authentication"

        # Canaux alternatifs courants
        self.alternative_channels = {
        'mobile_api': {
        'paths': [
        '/api/mobile',
        '/mobile/api',
        '/v1/mobile',
        '/app/api',
        '/api/app',
        '/m/api',
        '/mobile'
        ],
        'headers': {
        'User-Agent': 'MobileApp/1.0',
        'X-Platform': 'iOS',
        'X-App-Version': '1.0.0'
        }
        },
        'json_api': {
        'paths': [
        '/api',
        '/api/v1',
        '/api/v2',
        '/rest',
        '/rest/v1',
        '/service',
        '/services'
        ],
        'headers': {
        'Accept': 'application/json',
        'Content-Type': 'application/json'
        }
        },
        'xml_api': {
        'paths': [
        '/xml',
        '/xmlapi',
        '/soap',
        '/soap-api'
        ],
        'headers': {
        'Accept': 'application/xml',
        'Content-Type': 'application/xml'
        }
        },
        'legacy': {
        'paths': [
        '/old',
        '/legacy',
        '/v0',
        '/deprecated',
        '/old-api'
        ],
        'headers': {}
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des canaux alternatifs
        """
        self.logger.info(f" Scan Alternative Channels sur {self.target}")

        try:
            # 1. Découvrir les canaux alternatifs
            channels = await self._discover_alternative_channels()

            # 2. Tester chaque canal
            for channel_name, channel_info in channels.items():
                await self._test_channel_authentication(channel_name, channel_info)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Accès via canal faible
        """
        self.logger.info(f" Exploitation Alternative Channels sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_channel_auth':
                # Tenter d'accéder via le canal faible
                accessed = await self._attempt_channel_access(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _discover_alternative_channels(self) -> Dict:
        """
        Découvre les canaux alternatifs
        """
        discovered = {}

        for channel_name, config in self.alternative_channels.items():
            channel_paths = []

            for path in config['paths']:
                test_url = urllib.parse.urljoin(self.target, path)

                try:
                    # Tester avec les en-têtes appropriés
                    response, status, headers = await asyncio.wait_for(self.http.get(
                    test_url,
                    headers=config['headers']
                    ), timeout=5)

                    if status != 404:
                        channel_paths.append({
                        'url': test_url,
                        'status': status,
                        'content_type': headers.get('content-type', '')
                        })

                except Exception as e:
                    continue

            if channel_paths:
                discovered[channel_name] = {
                'config': config,
                'endpoints': channel_paths
                }

        return discovered

    async def _test_channel_authentication(self, channel_name: str, channel_info: Dict):
        """
        Teste l'authentification sur un canal alternatif
        """
        config = channel_info['config']
        endpoints = channel_info['endpoints']

        for endpoint in endpoints:
            url = endpoint['url']

            # 1. Tester sans authentification
            try:
                response_no_auth, status_no_auth, _ = await asyncio.wait_for(self.http.get(
                url,
                headers=config['headers']
                ), timeout=5)

                # 2. Tester avec authentification (simulée)
                auth_headers = config['headers'].copy()
                auth_headers['Authorization'] = 'Bearer test_token'

                response_with_auth, status_with_auth, _ = await asyncio.wait_for(self.http.get(
                url,
                headers=auth_headers
                ), timeout=5)

                # Analyser les différences
                await self._analyze_auth_differences(
                channel_name,
                endpoint,
                status_no_auth,
                status_with_auth,
                response_no_auth,
                response_with_auth
                )

            except Exception as e:
                continue

    async def _analyze_auth_differences(self, channel_name: str, endpoint: Dict,
    status_no_auth: int, status_with_auth: int,
    response_no_auth: str, response_with_auth: str):
        """
        Analyse les différences avec/sans authentification
        """
        # Pas de différence - authentification faible
        if status_no_auth == status_with_auth == 200:
            if response_no_auth == response_with_auth:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-NOAUTH-{len(self.vulnerabilities)+1}",
                name=f"Weak Authentication in {channel_name}",
                description=f"Channel {channel_name} provides same data with/without auth",
                severity=Severity.CRITICAL,
                cvss=9.0,
                url=endpoint['url'],
                category='weak_channel_auth',
                channel=channel_name,
                evidence=f"Same response with and without auth (status {status_no_auth})",
                solution="Implement proper authentication for all channels",
                references=[]
                )
                self.vulnerabilities.append(vuln)

            # Authentification requise sur canal web mais pas sur canal alternatif
            elif status_with_auth == 200 and status_no_auth == 200:
                # Vérifier si les réponses sont différentes (données sensibles)
                if len(response_with_auth) > len(response_no_auth) * 2:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-MOBILE-{len(self.vulnerabilities)+1}",
                    name=f"Weaker Authentication in {channel_name}",
                    description=f"Channel {channel_name} accepts requests without proper auth",
                    severity=Severity.HIGH,
                    cvss=8.0,
                    url=endpoint['url'],
                    category='weak_channel_auth',
                    channel=channel_name,
                    evidence=f"Access without auth returns {status_no_auth}",
                    solution="Apply same authentication requirements to all channels",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

    async def _attempt_channel_access(self, vuln: Vulnerability) -> bool:
        """
        Tente d'accéder via le canal faible
        """
        url = vuln.url

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)
            return status == 200 and len(response) > 100
        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Identifiez les API mobiles: /api/mobile, /mobile, /app",
        "2. Testez l'accès sans authentification",
        "3. Comparez avec la version web",
        "4. Vérifiez si les mêmes données sont accessibles",
        "5. Testez les versions de l'API: /v1, /v2, /v3",
        "6. Cherchez des endpoints de débogage"
        ],
        'tools': f"""
        # Test API mobile
        curl -H "User-Agent: MobileApp" {self.target}/api/mobile

        # Test API JSON
        curl -H "Accept: application/json" {self.target}/api/v1/users

        # Test API sans auth
        curl {self.target}/api/v1/admin

        # Test versions
        curl {self.target}/api/v1/version
        curl {self.target}/api/v2/version
        """
        }
