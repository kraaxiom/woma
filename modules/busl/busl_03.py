# modules/busl/busl_03.py
"""
WSTG-BUSL-03: Test Integrity Checks
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
import hashlib
import hmac
import base64
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_BUSL_03(BaseModule):
    """
    Module de test des contrôles d'intégrité
    Détecte les failles dans les checksums, signatures, hachages
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Integrity Checks"
        self.wstg_id = "WSTG-BUSL-03"
        self.description = "Test integrity controls like checksums and signatures"

        # Indicateurs de champs d'intégrité
        self.integrity_fields = [
        'hash', 'checksum', 'signature', 'hmac', 'digest',
        'integrity', 'verify', 'check', 'sum', 'md5', 'sha',
        'token', 'nonce', 'salt', 'crc', 'fingerprint'
        ]

        # Types de tests
        self.integrity_tests = [
        {
        'name': 'Missing integrity check',
        'test': self._test_missing_integrity
        },
        {
        'name': 'Weak hash algorithm',
        'test': self._test_weak_hash
        },
        {
        'name': 'Signature bypass',
        'test': self._test_signature_bypass
        },
        {
        'name': 'Checksum modification',
        'test': self._test_checksum_modification
        },
        {
        'name': 'Hash length extension',
        'test': self._test_length_extension
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des contrôles d'intégrité
        """
        self.logger.info(f" Scan Integrity Checks sur {self.target}")

        try:
            # 1. Trouver les champs d'intégrité
            integrity_fields = await self._find_integrity_fields()
            self.logger.info(f" {len(integrity_fields)} champs d'intégrité trouvés")

            # 2. Tester les contrôles d'intégrité
            for field in integrity_fields:
                await self._test_integrity_control(field)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement des contrôles d'intégrité
        """
        self.logger.info(f" Exploitation Integrity Checks sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'integrity_flaw':
                # Tenter de contourner le contrôle
                bypassed = await self._attempt_integrity_bypass(vuln)

                if bypassed:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_integrity_fields(self) -> List[Dict]:
        """
        Trouve les champs d'intégrité dans les formulaires et paramètres
        """
        fields = []

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # Chercher dans les formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for field in form['fields']:
                    field_name = field['name'].lower()
                    for integrity in self.integrity_fields:
                        if integrity in field_name:
                            fields.append({
                            'type': 'form',
                            'url': form['action'],
                            'method': form['method'],
                            'field': field,
                            'value': field.get('value', '')
                            })
                            break

            # Chercher dans les liens
            links = re.findall(r'href=["\']([^"\']+)["\']', response)
            for link in links:
                if '?' in link:
                    query = link.split('?', 1)[1]
                    for param in query.split('&'):
                        if '=' in param:
                            name, value = param.split('=', 1)
                            for integrity in self.integrity_fields:
                                if integrity in name.lower():
                                    fields.append({
                                    'type': 'url',
                                    'url': urllib.parse.urljoin(self.target, link.split('?')[0]),
                                    'parameter': name,
                                    'value': urllib.parse.unquote(value)
                                    })
                                    break

        except Exception as e:
            self.logger.debug(f"Erreur recherche champs intégrité: {e}")

        return fields

    async def _test_integrity_control(self, field_info: Dict):
        """
        Teste un contrôle d'intégrité spécifique
        """
        for test in self.integrity_tests:
            await test['test'](field_info)

    async def _test_missing_integrity(self, field_info: Dict):
        """
        Teste l'absence de contrôle d'intégrité
        """
        url = field_info.get('url', self.target)
        param = field_info.get('parameter', field_info.get('field', {}).get('name', ''))
        value = field_info.get('value', '')

        # Modifier la valeur et voir si c'est accepté
        modified_value = self._modify_value(value)

        try:
            if field_info['type'] == 'form':
                data = {param: modified_value}
                response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                params = {param: modified_value}
                response, status, headers = await asyncio.wait_for(self.http.get(url, params=params), timeout=5)

            if status in [200, 201, 202]:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-MISSING-{len(self.vulnerabilities)+1}",
                name="Missing Integrity Check",
                description=f"Parameter '{param}' accepts modified values without validation",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='integrity_flaw',
                parameter=param,
                evidence=f"Modified value '{modified_value}' was accepted",
                solution="Implement integrity checks for sensitive parameters",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    def _modify_value(self, value: str) -> str:
        """
        Modifie une valeur pour tester l'intégrité
        """
        if value.isdigit():
            return str(int(value) + 1)
        elif re.match(r'^[a-f0-9]+$', value):
            # Hash: modifier le dernier caractère
            if len(value) > 1:
                last_char = value[-1]
                new_char = chr((ord(last_char) + 1) % 256)
                return value[:-1] + new_char
        if value:
            # Chaîne normale: ajouter un caractère
            return value + 'x'
        return 'test'

    async def _test_weak_hash(self, field_info: Dict):
        """
        Teste les algorithmes de hachage faibles
        """
        value = field_info.get('value', '')
        url = field_info.get('url', self.target)

        weak_hashes = {
        'md5': (32, r'^[a-f0-9]{32}$'),
        'sha1': (40, r'^[a-f0-9]{40}$'),
        'crc32': (8, r'^[a-f0-9]{8}$')
        }

        for hash_name, (length, pattern) in weak_hashes.items():
            if re.match(pattern, value, re.IGNORECASE) and len(value) == length:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-WEAK-{len(self.vulnerabilities)+1}",
                name=f"Weak Hash Algorithm: {hash_name.upper()}",
                description=f"Weak {hash_name.upper()} hash used for integrity",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=url,
                category='integrity_flaw',
                hash_type=hash_name.upper(),
                hash_value=value[:20],
                evidence=f"{hash_name.upper()} hash detected",
                solution=f"Replace {hash_name.upper()} with SHA-256 or SHA-3",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                break

    async def _test_signature_bypass(self, field_info: Dict):
        """
        Teste le contournement de signature
        """
        url = field_info.get('url', self.target)
        param = field_info.get('parameter', field_info.get('field', {}).get('name', ''))
        value = field_info.get('value', '')

        if not value:
            return

        # Tester avec une signature vide
        try:
            if field_info['type'] == 'form':
                data = {param: ''}
                response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                params = {param: ''}
                response, status, headers = await asyncio.wait_for(self.http.get(url, params=params), timeout=5)

            if status in [200, 201, 202]:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-SIG-{len(self.vulnerabilities)+1}",
                name="Signature Bypass",
                description=f"Empty signature accepted for parameter '{param}'",
                severity=Severity.CRITICAL,
                cvss=9.0,
                url=url,
                category='integrity_flaw',
                parameter=param,
                evidence="Empty signature was accepted",
                solution="Validate signatures properly, reject empty signatures",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_checksum_modification(self, field_info: Dict):
        """
        Teste la modification de checksum
        """
        url = field_info.get('url', self.target)
        param = field_info.get('parameter', field_info.get('field', {}).get('name', ''))
        value = field_info.get('value', '')

        if not value:
            return

        # Modifier le checksum
        modified = self._modify_checksum(value)

        try:
            if field_info['type'] == 'form':
                data = {param: modified}
                response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)
            else:
                params = {param: modified}
                response, status, headers = await asyncio.wait_for(self.http.get(url, params=params), timeout=5)

            if status in [200, 201, 202]:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-CHECK-{len(self.vulnerabilities)+1}",
                name="Checksum Modification Accepted",
                description=f"Modified checksum '{modified[:20]}' was accepted",
                severity=Severity.HIGH,
                cvss=7.5,
                url=url,
                category='integrity_flaw',
                parameter=param,
                evidence=f"Modified checksum accepted",
                solution="Validate checksums cryptographically",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    def _modify_checksum(self, checksum: str) -> str:
        """
        Modifie un checksum
        """
        if len(checksum) >= 2:
            return checksum[1] + checksum[0] + checksum[2:]
        return 'invalid_checksum'

    async def _test_length_extension(self, field_info: Dict):
        """
        Teste la vulnérabilité à l'extension de longueur
        """
        # Test spécifique pour les hash MD5/SHA1
        value = field_info.get('value', '')
        if re.match(r'^[a-f0-9]{32,40}$', value):
            vuln = Vulnerability(
            id=f"{self.wstg_id}-LENEXT-{len(self.vulnerabilities)+1}",
            name="Potential Length Extension Vulnerability",
            description="Hash algorithm may be vulnerable to length extension attacks",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=field_info.get('url', self.target),
            category='integrity_flaw',
            evidence=f"Hash: {value[:20]}...",
            solution="Use HMAC instead of plain hash for integrity",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _attempt_integrity_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente de contourner un contrôle d'intégrité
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
                value_match = re.search(r'value=["\'](.*?)["\']', input_html, re.IGNORECASE)

                if name_match:
                    fields.append({
                    'name': name_match.group(1),
                    'type': type_match.group(1) if type_match else 'text',
                    'value': value_match.group(1) if value_match else ''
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
        "1. Identifiez les paramètres d'intégrité (hash, checksum, signature)",
        "2. Modifiez légèrement la valeur (changez un caractère)",
        "3. Soumettez la requête modifiée",
        "4. Si acceptée, le contrôle d'intégrité est inefficace",
        "5. Testez avec une signature vide ou nulle",
        "6. Essayez de supprimer complètement le paramètre"
        ],
        'tools': f"""
# Modifier un hash
curl '{vuln.url}?hash={vuln.hash_value[:20]}x'

# Supprimer la signature
curl '{vuln.url}'

# Tester avec signature vide
curl -X POST -d "signature=" {vuln.url}
        """
        }
