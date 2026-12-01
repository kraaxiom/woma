# modules/idnt/idnt_02.py
"""
WSTG-IDNT-02: Test User Registration Process
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_IDNT_02(BaseModule):
    """
    Module de test du processus d'inscription
    Vérifie les vulnérabilités dans l'enregistrement des utilisateurs
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test User Registration Process"
        self.wstg_id = "WSTG-IDNT-02"
        self.description = "Test user registration functionality for vulnerabilities"

        self.register_pages = [
            '/register', '/signup', '/sign-up', '/create-account',
            '/account/create', '/user/register', '/users/new',
            '/registration', '/join', '/signin/register',
            '/auth/register', '/auth/signup', '/account/signup'
        ]

        self.registration_fields = [
            'username', 'email', 'password', 'confirm_password',
            'first_name', 'last_name', 'full_name', 'display_name',
            'phone', 'mobile', 'address', 'city', 'country',
            'zip', 'postal', 'terms', 'accept_terms', 'newsletter'
        ]

        self.validation_tests = {
            'username': [
                ('a', 'Too short'),
                ('a' * 256, 'Too long'),
                ('admin', 'Reserved name'),
                ('<script>', 'XSS injection'),
                ('test@test', 'Email format'),
                ('user name', 'Space allowed?'),
                ('user-name', 'Special chars'),
                ('user_name', 'Underscore allowed?'),
                ('admin' * 10, 'Repeated pattern')
            ],
            'email': [
                ('user@', 'Invalid format'),
                ('user@domain', 'Missing TLD'),
                ('user@domain.', 'Invalid TLD'),
                ('user@.com', 'Missing domain'),
                ('user' * 50 + '@test.com', 'Too long local part'),
                ('<script>@test.com', 'XSS injection'),
                ('admin@test.com', 'Existing email'),
                ('test+alias@test.com', 'Plus addressing')
            ],
            'password': [
                ('123456', 'Too simple'),
                ('password', 'Common password'),
                ('a', 'Too short'),
                ('A' * 256, 'Too long'),
                (' ', 'Whitespace only'),
                ('<script>', 'XSS in password')
            ]
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du processus d'inscription
        """
        self.logger.info(f" Scan User Registration sur {self.target}")

        try:
            register_url = await self._find_register_page()
            if not register_url:
                self.logger.info(" Aucune page d'inscription trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page d'inscription: {register_url}")

            form_fields = await self._analyze_register_form(register_url)
            self.logger.info(f" {len(form_fields)} champs trouvés")

            await self._test_field_validation(register_url, form_fields)
            await self._test_multi_registration(register_url, form_fields)
            await self._test_email_confirmation(register_url)
            await self._test_privileged_registration(register_url, form_fields)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Création massive de comptes
        """
        self.logger.info(f" Exploitation User Registration sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'mass_registration':
                created = await self._attempt_mass_registration(vuln)

                if created:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_register_page(self) -> Optional[str]:
        """
        Trouve la page d'inscription
        """
        for page in self.register_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    indicators = [
                        'register', 'signup', 'create account',
                        'password', 'username', 'email'
                    ]

                    response_lower = response.lower()
                    match_count = sum(1 for ind in indicators if ind in response_lower)

                    if match_count >= 3:
                        return test_url

            except Exception as e:
                continue

        return None

    async def _analyze_register_form(self, register_url: str) -> List[Dict]:
        """
        Analyse le formulaire d'inscription
        """
        fields = []

        try:
            response, status, headers = await self.http.get(register_url)

            for field in self.registration_fields:
                name_pattern = rf'name=["\'].*?{field}.*?["\']'
                if re.search(name_pattern, response, re.IGNORECASE):
                    fields.append({
                        'name': field,
                        'type': self._determine_field_type(response, field),
                        'required': self._is_field_required(response, field)
                    })

                id_pattern = rf'id=["\'].*?{field}.*?["\']'
                if re.search(id_pattern, response, re.IGNORECASE):
                    if field not in [f['name'] for f in fields]:
                        fields.append({
                            'name': field,
                            'type': self._determine_field_type(response, field),
                            'required': self._is_field_required(response, field)
                        })

        except Exception as e:
            self.logger.debug(f"Erreur analyse formulaire: {e}")

        return fields

    def _determine_field_type(self, html: str, field: str) -> str:
        """
        Détermine le type d'un champ
        """
        type_match = re.search(
            rf'name=["\'].*?{field}.*?["\'][^>]*type=["\']([^"\']+)["\']',
            html, re.IGNORECASE
        )
        if type_match:
            return type_match.group(1)

        return 'text'

    def _is_field_required(self, html: str, field: str) -> bool:
        """
        Vérifie si un champ est requis
        """
        required_indicators = ['required', 'aria-required="true"', 'data-required']
        field_html = re.search(
            rf'<input[^>]*name=["\'].*?{field}.*?["\'][^>]*>',
            html, re.IGNORECASE
        )

        if field_html:
            field_content = field_html.group(0)
            for indicator in required_indicators:
                if indicator in field_content.lower():
                    return True

        return False

    async def _test_field_validation(self, register_url: str, fields: List[Dict]):
        """
        Teste la validation des champs
        """
        for field in fields:
            field_name = field['name']

            if field_name in self.validation_tests:
                for test_value, description in self.validation_tests[field_name]:
                    try:
                        data = self._build_registration_data(fields, {
                            field_name: test_value
                        })

                        response, status, headers = await self.http.post(
                            register_url,
                            data=data
                        )

                        issues = self._analyze_validation_response(
                            response, test_value, description
                        )

                        if issues:
                            vuln = Vulnerability(
                                id=f"{self.wstg_id}-VAL-{len(self.vulnerabilities)+1}",
                                name="Weak Input Validation",
                                description=f"Field '{field_name}' accepts invalid input: {description}",
                                severity=Severity.MEDIUM,
                                cvss=5.0,
                                url=register_url,
                                category='weak_validation',
                                field=field_name,
                                test_value=test_value[:100],
                                evidence=issues,
                                solution="Implement strict input validation",
                                references=[]
                            )
                            self.vulnerabilities.append(vuln)

                    except Exception as e:
                        continue

    def _build_registration_data(self, fields: List[Dict], overrides: Dict) -> Dict:
        """
        Construit les données d'inscription
        """
        import random
        import string
        import time

        data = {}
        timestamp = int(time.time())

        for field in fields:
            field_name = field['name']
            if field_name in overrides:
                data[field_name] = overrides[field_name]
            else:
                if 'username' in field_name:
                    data[field_name] = f"testuser{timestamp}"
                elif 'email' in field_name:
                    data[field_name] = f"test{timestamp}@test.com"
                elif 'password' in field_name:
                    data[field_name] = "Test123!@#"
                elif 'name' in field_name:
                    data[field_name] = "Test User"
                elif 'phone' in field_name:
                    data[field_name] = "1234567890"
                else:
                    data[field_name] = "test"

        return data

    def _analyze_validation_response(self, response: str, test_value: str, description: str) -> Optional[str]:
        """
        Analyse la réponse de validation
        """
        success_indicators = ['success', 'welcome', 'thank you', 'account created']
        error_indicators = ['error', 'invalid', 'required', 'must contain', 'cannot be']

        if 'invalid' in description or 'too short' in description or 'too long' in description:
            for indicator in success_indicators:
                if indicator in response.lower():
                    return f"Accepted invalid input: {test_value[:100]}"

        elif 'valid' in description:
            for indicator in error_indicators:
                if indicator in response.lower():
                    return f"Rejected valid input: {test_value[:100]}"

        return None

    async def _test_multi_registration(self, register_url: str, fields: List[Dict]):
        """
        Teste les inscriptions multiples
        """
        test_count = 5
        successful = 0

        for i in range(test_count):
            try:
                data = self._build_registration_data(fields, {})
                response, status, headers = await self.http.post(register_url, data=data)

                if 'success' in response.lower() or 'account created' in response.lower():
                    successful += 1

            except Exception as e:
                continue

        if successful == test_count:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-MULTI-{len(self.vulnerabilities)+1}",
                name="Mass Registration Possible",
                description=f"Created {test_count} accounts without rate limiting or captcha",
                severity=Severity.HIGH,
                cvss=7.0,
                url=register_url,
                category='mass_registration',
                evidence=f"Successfully created {successful}/{test_count} accounts",
                solution="Implement rate limiting and CAPTCHA",
                references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_email_confirmation(self, register_url: str):
        """
        Teste le processus de confirmation email
        """
        try:
            response, status, headers = await self.http.get(register_url)

            confirmation_indicators = [
                'confirm', 'verify', 'activation', 'email sent',
                'check your email', 'activation link'
            ]

            has_confirmation = any(ind in response.lower() for ind in confirmation_indicators)

            if not has_confirmation:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-CONF-{len(self.vulnerabilities)+1}",
                    name="Email Confirmation Missing",
                    description="No email confirmation step in registration process",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=register_url,
                    category='missing_confirmation',
                    evidence="No email confirmation mentioned",
                    solution="Implement email verification for new accounts",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_privileged_registration(self, register_url: str, fields: List[Dict]):
        """
        Teste l'auto-inscription à des rôles privilégiés
        """
        privileged_roles = ['admin', 'administrator', 'superadmin', 'moderator']

        for role in privileged_roles:
            data = self._build_registration_data(fields, {'role': role, 'user_role': role})

            try:
                response, status, headers = await self.http.post(register_url, data=data)

                if 'success' in response.lower() or 'account created' in response.lower():
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-PRIV-{len(self.vulnerabilities)+1}",
                        name="Privileged Self-Registration",
                        description=f"Possible to register as {role} via hidden fields",
                        severity=Severity.CRITICAL,
                        cvss=9.5,
                        url=register_url,
                        category='privileged_registration',
                        role=role,
                        evidence=f"Registration with role={role} accepted",
                        solution="Never trust client-side role assignments",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_mass_registration(self, vuln: Vulnerability) -> int:
        """
        Tente de créer plusieurs comptes
        """
        register_url = vuln.url
        created = 0

        fields = [{'name': 'username'}, {'name': 'email'}, {'name': 'password'}]

        for i in range(10):
            try:
                data = self._build_registration_data(fields, {})
                response, status, headers = await self.http.post(register_url, data=data)

                if 'success' in response.lower() or 'account created' in response.lower():
                    created += 1

            except Exception as e:
                continue

        return created

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                f"1. Accédez à la page d'inscription: {self.target}/register",
                "2. Testez des entrées invalides:",
                " - Username trop court (< 3 caractères)",
                " - Email sans @",
                " - Mot de passe faible '123456'",
                "3. Observez les messages d'erreur",
                "4. Testez les inscriptions multiples",
                "5. Vérifiez si l'email est confirmé",
                "6. Essayez d'ajouter role=admin dans le formulaire"
            ],
            'tools': f"""
# Test validation
curl -X POST -d "username=a&email=test&password=123" {self.target}/register

# Test mass registration
for i in {{1..10}}; do
        curl -X POST -d "username=test$i&email=test$i@test.com&password=Test123" {self.target}/register
done

# Test privileged registration
curl -X POST -d "username=admin&email=admin@test.com&password=Test123&role=admin" {self.target}/register
        """
        }
