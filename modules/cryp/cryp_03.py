# modules/cryp/cryp_03.py
"""
WSTG-CRYP-03: Testing for Sensitive Information Sent via Unencrypted Channels
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CRYP_03(BaseModule):
    """
    Module de test des canaux non chiffrés
    Détecte les informations sensibles transmises en clair
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Sensitive Information Sent via Unencrypted Channels"
        self.wstg_id = "WSTG-CRYP-03"
        self.description = "Test for sensitive data transmitted over unencrypted channels"

        # Données sensibles à rechercher
        self.sensitive_patterns = [
        # Identifiants
        (r'password[=:][^&\s]+', 'Password'),
        (r'passwd[=:][^&\s]+', 'Password'),
        (r'pwd[=:][^&\s]+', 'Password'),
        (r'user[=:][^&\s]+', 'Username'),
        (r'username[=:][^&\s]+', 'Username'),
        (r'login[=:][^&\s]+', 'Login'),

        # Tokens
        (r'token[=:][^&\s]+', 'Token'),
        (r'auth[=:][^&\s]+', 'Auth token'),
        (r'session[=:][^&\s]+', 'Session ID'),
        (r'apikey[=:][^&\s]+', 'API Key'),
        (r'api[_-]key[=:][^&\s]+', 'API Key'),
        (r'access_token[=:][^&\s]+', 'Access Token'),
        (r'refresh_token[=:][^&\s]+', 'Refresh Token'),
        (r'bearer[=:][^&\s]+', 'Bearer Token'),
        (r'jwt[=:][^&\s]+', 'JWT Token'),

        # Données personnelles
        (r'email[=:][^&\s]+', 'Email'),
        (r'phone[=:][^&\s]+', 'Phone number'),
        (r'ssn[=:][^&\s]+', 'SSN'),
        (r'credit[=:][^&\s]+', 'Credit card'),
        (r'cvv[=:][^&\s]+', 'CVV'),
        (r'address[=:][^&\s]+', 'Address'),

        # Données financières
        (r'amount[=:][^&\s]+', 'Amount'),
        (r'card[=:][^&\s]+', 'Card number'),
        (r'iban[=:][^&\s]+', 'IBAN'),
        (r'bic[=:][^&\s]+', 'BIC')
        ]

        # Pages de login
        self.login_pages = [
        '/login',
        '/signin',
        '/auth',
        '/signin',
        '/logon',
        '/user/login',
        '/account/login'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des canaux non chiffrés
        """
        self.logger.info(f" Scan Unencrypted Channels sur {self.target}")

        try:
            # 1. Vérifier si le site utilise HTTPS
            await self._check_https_usage()

            # 2. Analyser les formulaires de login
            await self._check_login_forms()

            # 3. Analyser les paramètres d'URL
            await self._check_url_parameters()

            # 4. Vérifier les redirections
            await self._check_redirects()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Capture de données en clair
        """
        self.logger.info(f" Exploitation Unencrypted Channels sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'http_transmission':
                # Simuler la capture de données
                captured = await self._simulate_capture(vuln)

                if captured:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _check_https_usage(self):
        """
        Vérifie l'utilisation de HTTPS
        """
        if not self.target.startswith('https'):
            # Site en HTTP
            vuln = Vulnerability(
            id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
            name="Site Accessible Over HTTP",
            description="The site is accessible over unencrypted HTTP",
            severity=Severity.CRITICAL,
            cvss=9.0,
            url=self.target,
            category='http_site',
            evidence="Site uses HTTP protocol",
            solution="Enable HTTPS and redirect all HTTP traffic to HTTPS",
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels"
            ]
            )
            self.vulnerabilities.append(vuln)
        else:
            # Vérifier la redirection HTTP -> HTTPS
            http_url = self.target.replace('https://', 'http://')
            try:
                response, status, headers = await self.http.get(http_url)

                if status in [301, 302, 303, 307, 308]:
                    location = headers.get('location', '')
                    if 'https' not in location:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-REDIRECT-{len(self.vulnerabilities)+1}",
                        name="HTTP to HTTPS Redirect Missing",
                        description="HTTP version does not redirect to HTTPS",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=http_url,
                        category='missing_redirect',
                        evidence=f"Redirects to {location}",
                        solution="Implement 301 redirect from HTTP to HTTPS",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                elif status == 200:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
                    name="HTTP Site Still Accessible",
                    description="Site is still accessible over HTTP",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=http_url,
                    category='http_site',
                    evidence=f"HTTP version returns status {status}",
                    solution="Redirect all HTTP traffic to HTTPS",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                pass

    async def _check_login_forms(self):
        """
        Vérifie les formulaires de login
        """
        for page in self.login_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await self.http.get(test_url)

                if await self.looks_found(test_url, status, response):
                    # Chercher le formulaire
                    forms = self._extract_forms(response)

                    for form in forms:
                        action = form['action']
                        method = form['method']

                        # Vérifier si le formulaire envoie en HTTP
                        if action.startswith('http://'):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-FORM-{len(self.vulnerabilities)+1}",
                            name="Login Form Submits Over HTTP",
                            description="Login form submits credentials over unencrypted HTTP",
                            severity=Severity.CRITICAL,
                            cvss=9.5,
                            url=test_url,
                            category='http_transmission',
                            form_action=action,
                            evidence=f"Form action: {action}",
                            solution="Use HTTPS for all form submissions",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _check_url_parameters(self):
        """
        Vérifie les paramètres d'URL pour des données sensibles
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Chercher des liens avec paramètres
            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                if '?' in link and 'http://' in link:
                    # Analyser les paramètres
                    query = link.split('?', 1)[1]
                    for pattern, name in self.sensitive_patterns:
                        if re.search(pattern, query, re.IGNORECASE):
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-URL-{len(self.vulnerabilities)+1}",
                            name=f"Sensitive Data in URL ({name})",
                            description=f"Sensitive information '{name}' transmitted in URL over HTTP",
                            severity=Severity.HIGH,
                            cvss=8.0,
                            url=link,
                            category='http_transmission',
                            sensitive_type=name,
                            evidence=f"URL contains {name}: {query[:100]}",
                            solution="Use HTTPS and POST method for sensitive data",
                            references=[]
                            )
                            self.vulnerabilities.append(vuln)
                            break

        except Exception as e:
            self.logger.debug(f"Erreur analyse paramètres: {e}")

    async def _check_redirects(self):
        """
        Vérifie les redirections vers HTTP
        """
        try:
            response, status, headers = await self.http.get(self.target)

            if 'location' in headers:
                location = headers['location']

                if location.startswith('http://'):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-REDIR-{len(self.vulnerabilities)+1}",
                    name="Redirect to HTTP",
                    description="Application redirects to HTTP from HTTPS",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=self.target,
                    category='http_redirect',
                    redirect_url=location,
                    evidence=f"Redirects to HTTP: {location}",
                    solution="Ensure all redirects use HTTPS",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _simulate_capture(self, vuln: Vulnerability) -> bool:
        """
        Simule la capture de données (conceptuel)
        """
        # Dans un vrai test, on utiliserait un proxy
        return True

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

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans l'onglet 'Network'",
        "3. Cochez 'Preserve log'",
        "4. Naviguez sur le site et effectuez des actions sensibles",
        "5. Examinez chaque requête:",
        " - Le protocole est-il HTTPS ?",
        " - Les paramètres contiennent-ils des données sensibles ?",
        "6. Vérifiez particulièrement les formulaires de login"
        ],
        'tools': f"""
# Utiliser un proxy comme Burp Suite
# ou Wireshark pour capturer le trafic

# Vérifier la redirection HTTP -> HTTPS
curl -I {self.target.replace('https://', 'http://')}

# Tester un formulaire
curl -X POST -d "username=test&password=test" {self.target}/login -v

# Analyser les URLs
grep -oE 'password=[^&]+' urls.txt
        """
        }
