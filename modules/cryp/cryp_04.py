# modules/cryp/cryp_04.py
"""
WSTG-CRYP-04: Testing for Weak Encryption
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import base64
import hashlib
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CRYP_04(BaseModule):
    """
    Module de test du chiffrement faible
    Détecte l'utilisation d'algorithmes de chiffrement obsolètes
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Weak Encryption"
        self.wstg_id = "WSTG-CRYP-04"
        self.description = "Test for weak encryption algorithms and implementations"

        # Algorithmes de hachage faibles
        self.weak_hashes = {
        'MD5': {
        'pattern': r'[a-f0-9]{32}',
        'crackable': True,
        'recommendation': 'Use SHA-256 or SHA-3'
        },
        'SHA1': {
        'pattern': r'[a-f0-9]{40}',
        'crackable': True,
        'recommendation': 'Use SHA-256 or SHA-3'
        },
        'SHA224': {
        'pattern': r'[a-f0-9]{56}',
        'crackable': False,
        'recommendation': 'SHA-224 is acceptable but prefer SHA-256'
        },
        'SHA256': {
        'pattern': r'[a-f0-9]{64}',
        'crackable': False,
        'recommendation': 'SHA-256 is acceptable'
        },
        'SHA384': {
        'pattern': r'[a-f0-9]{96}',
        'crackable': False,
        'recommendation': 'SHA-384 is acceptable'
        },
        'SHA512': {
        'pattern': r'[a-f0-9]{128}',
        'crackable': False,
        'recommendation': 'SHA-512 is acceptable'
        }
        }

        # Algorithmes de chiffrement faibles
        self.weak_encryption = {
        'DES': {
        'indicators': ['DES', 'DES-', '3DES'],
        'key_size': 56,
        'recommendation': 'Use AES-256'
        },
        'RC2': {
        'indicators': ['RC2'],
        'key_size': 40-128,
        'recommendation': 'Use AES-256'
        },
        'RC4': {
        'indicators': ['RC4', 'ARCFOUR'],
        'key_size': 40-2048,
        'recommendation': 'Use AES-256'
        },
        'Blowfish': {
        'indicators': ['Blowfish'],
        'key_size': 32-448,
        'recommendation': 'Use AES-256'
        },
        'IDEA': {
        'indicators': ['IDEA'],
        'key_size': 128,
        'recommendation': 'Use AES-256'
        }
        }

        # Encodages courants (pas du chiffrement)
        self.encodings = {
        'base64': r'^[A-Za-z0-9+/]+=*$',
        'base64url': r'^[A-Za-z0-9_-]+$',
        'hex': r'^[0-9a-f]+$',
        'urlencode': r'%[0-9a-f]{2}'
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection du chiffrement faible
        """
        self.logger.info(f" Scan Weak Encryption sur {self.target}")

        try:
            # 1. Analyser les cookies
            await self._analyze_cookies()

            # 2. Analyser les paramètres d'URL
            await self._analyze_parameters()

            # 3. Analyser le JavaScript
            await self._analyze_javascript()

            # 4. Vérifier les en-têtes de chiffrement
            await self._check_encryption_headers()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Cassage de hash
        """
        self.logger.info(f" Exploitation Weak Encryption sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_hash':
                # Tenter de casser le hash
                cracked = await self._attempt_hash_crack(vuln)

                if cracked:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.cracked_value = cracked
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _analyze_cookies(self):
        """
        Analyse les cookies pour détecter un chiffrement faible
        """
        try:
            response, status, headers = await self.http.get(self.target)

            if 'set-cookie' in headers:
                cookies = headers['set-cookie']

                # Extraire chaque cookie
                cookie_list = cookies.split(',') if ',' in cookies else [cookies]

                for cookie in cookie_list:
                    if '=' in cookie:
                        name, value = cookie.split('=', 1)
                        value = value.split(';')[0].strip()

                        await self._analyze_value(value, f"Cookie: {name}", self.target)

        except Exception as e:
            self.logger.debug(f"Erreur analyse cookies: {e}")

    async def _analyze_parameters(self):
        """
        Analyse les paramètres d'URL pour détecter un chiffrement faible
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher des liens avec paramètres
            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                if '?' in link:
                    query = link.split('?', 1)[1]
                    for param in query.split('&'):
                        if '=' in param:
                            name, value = param.split('=', 1)
                            await self._analyze_value(urllib.parse.unquote(value), f"Parameter: {name}", link)

        except Exception as e:
            self.logger.debug(f"Erreur analyse paramètres: {e}")

    async def _analyze_javascript(self):
        """
        Analyse le JavaScript pour détecter des fonctions de chiffrement
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher du JavaScript
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', response, re.DOTALL | re.IGNORECASE)

            crypto_indicators = [
            'md5', 'sha1', 'sha256', 'btoa', 'atob',
            'encrypt', 'decrypt', 'cipher', 'CryptoJS',
            'encryption', 'decryption', 'hash'
            ]

            for script in scripts:
                for indicator in crypto_indicators:
                    if indicator in script.lower():
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-JS-{len(self.vulnerabilities)+1}",
                        name="Client-Side Encryption Detected",
                        description=f"Client-side encryption function '{indicator}' detected",
                        severity=Severity.MEDIUM,
                        cvss=5.0,
                        url=self.target,
                        category='client_side_crypto',
                        evidence=f"JavaScript contains: {indicator}",
                        solution="Perform encryption server-side, never trust client-side crypto",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        except Exception as e:
            self.logger.debug(f"Erreur analyse JavaScript: {e}")

    async def _analyze_value(self, value: str, context: str, url: str):
        """
        Analyse une valeur pour détecter un chiffrement faible
        """
        # Vérifier les encodages d'abord
        for encoding_name, encoding_pattern in self.encodings.items():
            if re.match(encoding_pattern, value, re.IGNORECASE):
                # C'est un encodage, pas un chiffrement
                return

        # Vérifier les hash faibles
        for hash_name, hash_info in self.weak_hashes.items():
            if re.match(hash_info['pattern'], value, re.IGNORECASE) and len(value) == len(hash_info['pattern'].replace('[a-f0-9]{', '').replace('}', '')):
                if hash_info['crackable']:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-HASH-{len(self.vulnerabilities)+1}",
                    name=f"Weak Hash Algorithm: {hash_name}",
                    description=f"{hash_name} hash detected in {context}",
                    severity=Severity.HIGH,
                    cvss=7.5,
                    url=url,
                    category='weak_hash',
                    hash_type=hash_name,
                    hash_value=value[:50],
                    evidence=f"{hash_name} hash found: {value[:50]}...",
                    solution=hash_info['recommendation'],
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    return

    async def _check_encryption_headers(self):
        """
        Vérifie les en-têtes liés au chiffrement
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Vérifier Content-Security-Policy
            if 'content-security-policy' in headers:
                csp = headers['content-security-policy']
                if 'unsafe-inline' in csp or 'unsafe-eval' in csp:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-CSP-{len(self.vulnerabilities)+1}",
                    name="Weak Content Security Policy",
                    description="CSP allows unsafe-inline or unsafe-eval",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='weak_csp',
                    evidence=f"CSP: {csp[:100]}",
                    solution="Use strong CSP without unsafe directives",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            # Vérifier Strict-Transport-Security
            if 'strict-transport-security' not in headers and self.target.startswith('https'):
                vuln = Vulnerability(
                id=f"{self.wstg_id}-HSTS-{len(self.vulnerabilities)+1}",
                name="HSTS Header Missing",
                description="HTTPS site missing HSTS header",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=self.target,
                category='missing_hsts',
                evidence="No Strict-Transport-Security header",
                solution="Enable HSTS with appropriate max-age",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur check en-têtes: {e}")

    async def _attempt_hash_crack(self, vuln: Vulnerability) -> Optional[str]:
        """
        Tente de casser un hash faible
        """
        hash_value = vuln.hash_value
        hash_type = vuln.hash_type

        # Dictionnaire de mots de passe communs pour test
        common_passwords = [
        'password', '123456', '12345678', 'qwerty', 'abc123',
        'monkey', 'letmein', 'dragon', '111111', 'baseball',
        'iloveyou', 'trustno1', 'sunshine', 'master', 'welcome',
        'shadow', 'ashley', 'football', 'jesus', 'michael',
        'ninja', 'mustang', 'password1', 'admin', 'root'
        ]

        for password in common_passwords:
            if hash_type == 'MD5':
                if hashlib.md5(password.encode()).hexdigest() == hash_value:
                    return password
            elif hash_type == 'SHA1':
                if hashlib.sha1(password.encode()).hexdigest() == hash_value:
                    return password

        return None

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Identifiez les valeurs suspectes (cookies, paramètres)",
        "2. Essayez de les décoder:",
        " - Base64: echo 'valeur' | base64 -d",
        " - Hex: echo 'valeur' | xxd -r -p",
        "3. Si c'est un hash, essayez de le casser:",
        " - Utilisez des outils comme hashcat ou john",
        " - Consultez des bases de données en ligne",
        "4. Vérifiez les fonctions de hachage dans le JavaScript"
        ],
        'tools': f"""
# Décodage base64
echo "VALEUR" | base64 -d

# Décodage hex
echo "VALEUR" | xxd -r -p

# Casser un hash MD5 avec hashcat
hashcat -m 0 -a 0 hash.txt rockyou.txt

# Vérifier les algorithmes
curl {self.target} | grep -E '(md5|sha1|base64|crypto)'

# Analyse avec hash-identifier
hash-identifier VALEUR_HASH
        """
        }
