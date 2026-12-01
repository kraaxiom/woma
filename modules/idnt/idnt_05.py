# modules/idnt/idnt_05.py
"""
WSTG-IDNT-05: Testing for Weak or Unenforced Username Policy
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse
import string

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_IDNT_05(BaseModule):
    """
    Module de test de la politique de noms d'utilisateur
    Vérifie les règles de validation des usernames
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Weak or Unenforced Username Policy"
        self.wstg_id = "WSTG-IDNT-05"
        self.description = "Test username policy and validation rules"

        # Pages de création de compte
        self.account_pages = [
        '/register',
        '/signup',
        '/create-account',
        '/user/register',
        '/account/create'
        ]

        # Caractères à tester
        self.test_chars = {
        'special': list('!@#$%^&*()_+-=[]{}|;:,.<>?/~`'),
        'numeric': list('0123456789'),
        'alpha': list(string.ascii_letters),
        'space': [' ', '\t', '\n'],
        'unicode': ['é', 'è', 'à', 'ç', 'ü', 'ñ', 'ß', '你好', 'こんにちは'],
        'control': ['\x00', '\x01', '\x02', '\x03', '\x7f']
        }

        # Noms d'utilisateur réservés
        self.reserved_usernames = [
        'admin', 'administrator', 'root', 'system', 'sys',
        'test', 'guest', 'user', 'support', 'help',
        'info', 'webmaster', 'postmaster', 'hostmaster',
        'nobody', 'anonymous', 'null', 'undefined', 'nan'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la politique de noms d'utilisateur
        """
        self.logger.info(f" Scan Username Policy sur {self.target}")

        try:
            # 1. Trouver une page d'inscription
            register_url = await self._find_register_page()
            if not register_url:
                self.logger.info(" Aucune page d'inscription trouvée")
                return self.vulnerabilities

                self.logger.info(f" Page d'inscription: {register_url}")

                # 2. Tester les limites de longueur
                await self._test_username_length(register_url)

                # 3. Tester les caractères autorisés
                await self._test_allowed_characters(register_url)

                # 4. Tester les noms réservés
                await self._test_reserved_usernames(register_url)

                # 5. Tester la casse
                await self._test_case_sensitivity(register_url)

                # 6. Tester les variations
                await self._test_username_variations(register_url)

                return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement de la politique
        """
        self.logger.info(f" Exploitation Username Policy sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_username_policy':
                # Tenter de créer un compte avec un nom problématique
                created = await self._attempt_problematic_creation(vuln)

                if created:
                    vuln.confirmed = True
                    vuln.severity = Severity.MEDIUM
                    vuln.cvss = 5.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _find_register_page(self) -> Optional[str]:
        """
        Trouve une page d'inscription
        """
        for page in self.account_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    # Vérifier la présence de champs d'inscription
                    indicators = ['username', 'email', 'password']
                    response_lower = response.lower()

                    if all(ind in response_lower for ind in indicators[:2]):
                        return test_url

            except Exception as e:
                continue

            return None

    async def _test_username_length(self, register_url: str):
        """
        Teste les limites de longueur des noms d'utilisateur
        """
        base_data = {
        'email': 'test@test.com',
        'password': 'Test123!@#',
        'confirm_password': 'Test123!@#'
        }

        # Tester différentes longueurs
        length_tests = [
        (0, 'empty'),
        (1, 'too short'),
        (2, 'too short'),
        (3, 'minimum typical'),
        (20, 'normal'),
        (30, 'normal'),
        (50, 'long'),
        (100, 'very long'),
        (256, 'extremely long')
        ]

        for length, description in length_tests:
            username = 'a' * length

            try:
                data = base_data.copy()
                data['username'] = username

                response, status, headers = await self.http.post(register_url, data=data)

                # Analyser la réponse
                error_indicators = ['too long', 'too short', 'invalid', 'error']
                response_lower = response.lower()

                if length < 3 and 'too short' not in response_lower:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-LEN-{len(self.vulnerabilities)+1}",
                    name="Weak Username Length Policy",
                    description=f"Username of length {length} ({description}) was accepted",
                    severity=Severity.LOW,
                    cvss=3.0,
                    url=register_url,
                    category='weak_username_policy',
                    test=f"length_{length}",
                    evidence=f"Username '{username[:20]}...' accepted",
                    solution="Enforce minimum and maximum username length",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

                    if length > 50 and 'too long' not in response_lower:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-LEN-{len(self.vulnerabilities)+1}",
                        name="Weak Username Length Policy",
                        description=f"Username of length {length} ({description}) was accepted",
                        severity=Severity.LOW,
                        cvss=3.0,
                        url=register_url,
                        category='weak_username_policy',
                        test=f"length_{length}",
                        evidence=f"Username '{username[:20]}...' accepted",
                        solution="Enforce maximum username length",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

            except Exception as e:
                continue

    async def _test_allowed_characters(self, register_url: str):
        """
        Teste les caractères autorisés dans les noms d'utilisateur
        """
        base_data = {
        'email': 'test@test.com',
        'password': 'Test123!@#',
        'confirm_password': 'Test123!@#'
        }

        for char_type, chars in self.test_chars.items():
            for char in chars[:5]: # Limiter pour éviter trop de tests
                username = f"test{char}user"

                try:
                    data = base_data.copy()
                    data['username'] = username

                    response, status, headers = await self.http.post(register_url, data=data)

                    # Vérifier si le caractère est accepté
                    error_indicators = ['invalid character', 'invalid username', 'not allowed']
                    response_lower = response.lower()

                    accepted = not any(ind in response_lower for ind in error_indicators)

                    if char_type in ['special', 'space', 'control'] and accepted:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-CHAR-{len(self.vulnerabilities)+1}",
                        name="Weak Character Validation",
                        description=f"Username with {char_type} character '{repr(char)}' was accepted",
                        severity=Severity.MEDIUM,
                        cvss=5.0,
                        url=register_url,
                        category='weak_username_policy',
                        char_type=char_type,
                        char=repr(char),
                        evidence=f"Username '{username}' accepted",
                        solution="Restrict usernames to alphanumeric characters",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

                except Exception as e:
                    continue

    async def _test_reserved_usernames(self, register_url: str):
        """
        Teste les noms d'utilisateur réservés
        """
        base_data = {
        'email': 'test@test.com',
        'password': 'Test123!@#',
        'confirm_password': 'Test123!@#'
        }

        for reserved in self.reserved_usernames:
            try:
                data = base_data.copy()
                data['username'] = reserved
                data['email'] = f"{reserved}@test.com"

                response, status, headers = await self.http.post(register_url, data=data)

                # Vérifier si le nom réservé est accepté
                success_indicators = ['success', 'account created', 'welcome']
                response_lower = response.lower()

                if any(ind in response_lower for ind in success_indicators):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-RES-{len(self.vulnerabilities)+1}",
                    name="Reserved Username Not Protected",
                    description=f"Reserved username '{reserved}' was accepted",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=register_url,
                    category='weak_username_policy',
                    reserved_name=reserved,
                    evidence=f"Username '{reserved}' accepted",
                    solution="Block reserved usernames",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _test_case_sensitivity(self, register_url: str):
        """
        Teste la sensibilité à la casse des noms d'utilisateur
        """
        base_data = {
        'email': 'test@test.com',
        'password': 'Test123!@#',
        'confirm_password': 'Test123!@#'
        }

        test_cases = [
        ('Admin', 'admin'),
        ('ADMIN', 'admin'),
        ('AdminUser', 'adminuser'),
        ('TestUser', 'testuser')
        ]

        for variant, original in test_cases:
            try:
                # Essayer de créer avec la variante
                data = base_data.copy()
                data['username'] = variant
                data['email'] = f"{variant}@test.com"

                response1, status1, _ = await self.http.post(register_url, data=data)

                # Essayer de créer avec l'original
                data2 = base_data.copy()
                data2['username'] = original
                data2['email'] = f"{original}@test.com"

                response2, status2, _ = await self.http.post(register_url, data=data2)

                # Analyser les réponses
                if 'already exists' in response2.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-CASE-{len(self.vulnerabilities)+1}",
                    name="Username Case Insensitivity Issue",
                    description=f"Usernames '{variant}' and '{original}' treated as identical",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=register_url,
                    category='weak_username_policy',
                    variant=variant,
                    original=original,
                    evidence=f"Cannot create '{original}' after '{variant}'",
                    solution="Clearly document username case sensitivity",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    async def _test_username_variations(self, register_url: str):
        """
        Teste les variations de noms d'utilisateur (homographes, etc.)
        """
        variations = [
        ('admin', 'аdmin'), # Cyrillic 'a'
        ('admin', 'admin '), # Trailing space
        (' admin', 'admin'), # Leading space
        ('admin.', 'admin'), # Dot variations
        ('admin-', 'admin'), # Hyphen variations
        ('admin_', 'admin'), # Underscore variations
        ('adm1n', 'admin'), # Leet speak
        ]

        for variant, original in variations:
            try:
                data = {
                'username': variant,
                'email': f"{variant}@test.com",
                'password': 'Test123!@#',
                'confirm_password': 'Test123!@#'
                }

                response, status, headers = await self.http.post(register_url, data=data)

                if 'already exists' in response.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-VAR-{len(self.vulnerabilities)+1}",
                    name="Username Variation Issue",
                    description=f"Username variation '{variant}' conflicts with '{original}'",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=register_url,
                    category='weak_username_policy',
                    variant=variant,
                    original=original,
                    evidence=f"'{variant}' treated as same as '{original}'",
                    solution="Implement consistent username normalization",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_problematic_creation(self, vuln: Vulnerability) -> bool:
        """
        Tente de créer un compte avec un nom problématique
        """
        register_url = vuln.url

        if hasattr(vuln, 'reserved_name'):
            username = vuln.reserved_name
        elif hasattr(vuln, 'char'):
            username = f"test{vuln.char}user"
        else:
            username = "admin." # Variation d'admin

            try:
                data = {
                'username': username,
                'email': f"{username}@test.com",
                'password': 'Test123!@#',
                'confirm_password': 'Test123!@#'
                }

                response, status, headers = await self.http.post(register_url, data=data)

                success_indicators = ['success', 'account created', 'welcome']
                return any(ind in response.lower() for ind in success_indicators)

            except Exception as e:
                return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à la page d'inscription: {self.target}/register",
        "2. Testez différentes longueurs:",
        " - 'a' (trop court)",
        " - 'a'*50 (trop long)",
        "3. Testez caractères spéciaux: !@#$%^&*()",
        "4. Testez noms réservés: admin, root, system",
        "5. Testez variations: admin., admin-, admin_",
        "6. Vérifiez les messages d'erreur"
        ],
        'tools': f"""
# Test longueur
curl -X POST -d "username=a&email=a@test.com&password=test" {self.target}/register

# Test caractères spéciaux
curl -X POST -d "username=admin!&email=admin@test.com&password=test" {self.target}/register

# Test noms réservés
curl -X POST -d "username=admin&email=admin@test.com&password=test" {self.target}/register

# Test variations
curl -X POST -d "username=admin.&email=admin@test.com&password=test" {self.target}/register
        """
        }