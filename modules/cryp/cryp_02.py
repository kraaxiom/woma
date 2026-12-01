# modules/cryp/cryp_02.py
"""
WSTG-CRYP-02: Testing for Padding Oracle
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import time
import base64
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CRY_02(BaseModule):
    """
    Module de test des padding oracle
    Détecte les vulnérabilités de déchiffrement par oracle de padding
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Padding Oracle"
        self.wstg_id = "WSTG-CRYP-02"
        self.description = "Test for padding oracle vulnerabilities"

        # Indicateurs d'oracle de padding
        self.padding_oracle_indicators = [
        'padding',
        'invalid padding',
        'decryption failed',
        'bad decrypt',
        'decoding error',
        'cryptographic failure',
        'unpad',
        'pkcs7',
        'cbc',
        'iv incorrect',
        'block size'
        ]

        # Paramètres communs pour les tests
        self.test_params = [
        'data',
        'encrypted',
        'token',
        'ciphertext',
        'crypted',
        'enc',
        'e',
        'payload',
        'p',
        'input'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des padding oracle
        """
        self.logger.info(f" Scan Padding Oracle sur {self.target}")

        try:
            # 1. Trouver les paramètres potentiels
            params = await self._find_encrypted_params()
            self.logger.info(f" {len(params)} paramètres potentiels trouvés")

            # 2. Tester chaque paramètre
            for param in params:
                await self._test_padding_oracle(param)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Déchiffrement via oracle
        """
        self.logger.info(f" Exploitation Padding Oracle sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'padding_oracle':
                # Tenter de déchiffrer
                decrypted = await self._attempt_decryption(vuln)

                if decrypted:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.decrypted_data = decrypted
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_encrypted_params(self) -> List[Dict]:
        """
        Trouve les paramètres qui semblent contenir des données chiffrées
        """
        params = []

        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher dans les liens
            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                if '?' in link:
                    path, query = link.split('?', 1)
                    for param_value in query.split('&'):
                        if '=' in param_value:
                            name, value = param_value.split('=', 1)

                            # Vérifier si la valeur ressemble à du chiffré
                            if self._looks_like_encrypted(value):
                                params.append({
                                'url': urllib.parse.urljoin(self.target, path),
                                'param': name,
                                'value': value,
                                'method': 'GET'
                                })

            # Chercher dans les formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for field in form['fields']:
                    if self._looks_like_encrypted(field.get('value', '')):
                        params.append({
                        'url': form['action'],
                        'param': field['name'],
                        'value': field.get('value', ''),
                        'method': form['method'],
                        'form': form
                        })

        except Exception as e:
            self.logger.debug(f"Erreur recherche paramètres: {e}")

        return params

    def _looks_like_encrypted(self, value: str) -> bool:
        """
        Détermine si une valeur ressemble à du chiffré
        """
        # Base64 (longueur multiple de 4, caractères spécifiques)
        if re.match(r'^[A-Za-z0-9+/=]+$', value) and len(value) % 4 == 0 and len(value) > 16:
            return True

        # Hexadécimal (longueur paire, seulement 0-9a-f)
        if re.match(r'^[0-9a-f]+$', value, re.IGNORECASE) and len(value) % 2 == 0 and len(value) > 32:
            return True

        # Patterns de paramètres
        for param_name in self.test_params:
            if param_name in value.lower():
                return True

        return False

    async def _test_padding_oracle(self, param_info: Dict):
        """
        Teste un paramètre pour padding oracle
        """
        url = param_info['url']
        param = param_info['param']
        original_value = param_info['value']
        method = param_info.get('method', 'GET')

        # Modifier le dernier byte pour tester les erreurs de padding
        responses = {}

        for i in range(16): # Tester différentes modifications
            # Modifier la valeur
            modified = self._modify_last_byte(original_value, i)

            try:
                if method == 'GET':
                    test_url = f"{url}?{param}={urllib.parse.quote(modified)}"
                    response, status, headers = await self.http.get(test_url)
                else:
                    data = {param: modified}
                    response, status, headers = await self.http.post(url, data=data)

                responses[i] = {
                'status': status,
                'length': len(response),
                'has_padding_error': self._has_padding_error(response)
                }

            except Exception as e:
                continue

        # Analyser les différences
        if self._detect_padding_oracle(responses):
            vuln = Vulnerability(
            id=f"{self.wstg_id}-ORACLE-{len(self.vulnerabilities)+1}",
            name="Padding Oracle Vulnerability",
            description=f"Parameter '{param}' reveals padding information",
            severity=Severity.CRITICAL,
            cvss=9.0,
            url=url,
            category='padding_oracle',
            parameter=param,
            evidence=f"Different responses for modified padding",
            solution="Use authenticated encryption (AEAD) and handle errors uniformly",
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/02-Testing_for_Padding_Oracle",
            "https://robertheaton.com/2013/07/29/padding-oracle-attack/"
            ]
            )
            self.vulnerabilities.append(vuln)

    def _modify_last_byte(self, value: str, modification: int) -> str:
        """
        Modifie le dernier byte d'une valeur chiffrée
        """
        try:
            # Essayer de décoder en base64
            decoded = base64.b64decode(value)
            if decoded:
                # Modifier le dernier byte
                modified = bytearray(decoded)
                if len(modified) > 0:
                    modified[-1] ^= modification
                    return base64.b64encode(modified).decode()
        except:
            pass

        # Si ce n'est pas du base64, modifier la chaîne hex
        if re.match(r'^[0-9a-f]+$', value, re.IGNORECASE):
            if len(value) >= 2:
                last_byte = value[-2:]
                try:
                    byte_val = int(last_byte, 16)
                    modified_byte = byte_val ^ modification
                    return value[:-2] + f"{modified_byte:02x}"
                except:
                    pass

        return value

    def _has_padding_error(self, response: str) -> bool:
        """
        Vérifie si la réponse indique une erreur de padding
        """
        response_lower = response.lower()
        for indicator in self.padding_oracle_indicators:
            if indicator in response_lower:
                return True
        return False

    def _detect_padding_oracle(self, responses: Dict) -> bool:
        """
        Détecte si les réponses révèlent un oracle de padding
        """
        # Compter les différents types de réponses
        statuses = {}
        lengths = {}
        padding_errors = {}

        for i, resp in responses.items():
            statuses[resp['status']] = statuses.get(resp['status'], 0) + 1
            lengths[resp['length']] = lengths.get(resp['length'], 0) + 1
            if resp['has_padding_error']:
                padding_errors[i] = True

        # S'il y a des variations selon la modification
        if len(statuses) > 1 or len(lengths) > 1:
            # Et que certaines modifications causent des erreurs de padding spécifiques
            if padding_errors and len(padding_errors) != len(responses):
                return True

        return False

    async def _attempt_decryption(self, vuln: Vulnerability) -> Optional[str]:
        """
        Tente de déchiffrer via l'oracle
        """
        # Dans un vrai test, on implémenterait l'attaque par padding oracle
        # C'est complexe et nécessite de nombreuses requêtes
        # Pour l'instant, on simule
        return None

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
        f"1. Capturez une requête avec le paramètre {vuln.parameter}",
        "2. Modifiez le dernier byte de la valeur chiffrée",
        "3. Observez les réponses:",
        " - Certaines modifications causent-elles des erreurs spécifiques ?",
        " - Les messages d'erreur mentionnent-ils 'padding' ?",
        "4. Si les erreurs varient, il y a probablement un oracle de padding"
        ],
        'tools': f"""
# Utiliser PadBuster (outil spécialisé)
padbuster {self.target} "{vuln.url}" {vuln.param} 8 -cookies "session=..."

# Tester manuellement avec curl
curl "{vuln.url}?{vuln.param}=VALEUR_MODIFIEE"
        """
        }
