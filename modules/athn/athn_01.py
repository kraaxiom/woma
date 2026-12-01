# modules/athn/athn_01.py
"""
WSTG-ATHN-01: Testing for Credentials Transported over an Encrypted Channel
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import asyncio
import re
from typing import List, Dict, Optional
import urllib.parse
import socket
import ssl

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHN_01(BaseModule):
    """
    Module de test du transport des identifiants
    Vérifie que les identifiants sont transmis de manière sécurisée
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Credentials Transport"
        self.wstg_id = "WSTG-ATHN-01"
        self.description = "Test if credentials are transmitted over encrypted channels"

        # Pages d'authentification courantes
        self.login_pages = [
        '/login', '/signin', '/auth', '/signin', '/logon',
        '/user/login', '/account/login', '/admin/login',
        '/wp-login.php', '/wp-admin', '/administrator',
        '/login.jsp', '/login.asp', '/login.aspx'
        ]

        # Champs sensibles
        self.sensitive_fields = [
        'password', 'passwd', 'pwd', 'pass',
        'creditcard', 'ccnumber', 'cvv', 'cvc',
        'ssn', 'social', 'taxid', 'pin'
        ]

        # Indicateurs de formulaire de login
        self.login_indicators = [
        'type="password"',
        'name="password"',
        'name="passwd"',
        'name="pwd"',
        'placeholder="Password"',
        'login-form',
        'signin-form'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du transport des identifiants
        """
        self.logger.info(f" Scan Credentials Transport sur {self.target}")

        try:
            # 1. Vérifier si le site utilise HTTPS
            await self._check_https_usage()

            # 2. Trouver les formulaires de login
            login_forms = await self._find_login_forms()
            self.logger.info(f" {len(login_forms)} formulaires de login trouvés")

            # 3. Tester chaque formulaire
            for form in login_forms:
                await self._test_login_form(form)

            # 4. Vérifier les cookies de session
            await self._check_session_cookies()

            # 5. Tester les redirections
            await self._test_redirects()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Capture de trafic
        """
        self.logger.info(f" Exploitation Credentials Transport sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'http_login':
                # Vérifier si on peut capturer les identifiants
                captured = await self._simulate_traffic_capture(vuln)

                if captured:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _check_https_usage(self):
        """
        Vérifie si le site utilise HTTPS
        """
        # Tester HTTPS
        if not self.target.startswith('https'):
            https_url = self.target.replace('http://', 'https://')

            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(https_url), timeout=5)

                if await self.looks_found(https_url, status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-HTTPS-{len(self.vulnerabilities)+1}",
                    name="HTTPS Available But Not Enforced",
                    description="Site is accessible over HTTPS but not enforced",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=https_url,
                    category='https_not_enforced',
                    evidence=f"HTTPS version accessible (status {status})",
                    solution="Enforce HTTPS for all pages, especially login",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
            except:
                pass

        # Tester la configuration SSL/TLS
        await self._test_ssl_tls_config()

    async def _test_ssl_tls_config(self):
        """
        Teste la configuration SSL/TLS
        """
        if not self.target.startswith('https'):
            return

        hostname = self._extract_hostname(self.target)
        port = 443

        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    protocol_version = ssock.version()

                    # Vérifier les versions faibles
                    weak_versions = ['SSLv3', 'TLSv1', 'TLSv1.1']
                    if any(weak in protocol_version for weak in weak_versions):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-SSL-{len(self.vulnerabilities)+1}",
                        name="Weak TLS Version",
                        description=f"Server supports weak protocol: {protocol_version}",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=self.target,
                        category='weak_tls',
                        evidence=f"Protocol: {protocol_version}",
                        solution="Disable SSLv3, TLSv1.0, and TLSv1.1",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur test SSL/TLS: {e}")

    async def _find_login_forms(self) -> List[Dict]:
        """
        Trouve les formulaires de login
        """
        forms = []

        async def check_page(page):
            test_url = urllib.parse.urljoin(self.target, page)
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if status == 200:
                    form_data = self._extract_login_form(response, test_url)
                    if form_data:
                        form_data['url'] = test_url
                        forms.append(form_data)
            except Exception:
                pass

        await asyncio.gather(*[check_page(p) for p in self.login_pages], return_exceptions=True)

        # Chercher aussi dans la page principale
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(self.target), timeout=5)
            form_data = self._extract_login_form(response, self.target)
            if form_data:
                form_data['url'] = self.target
                forms.append(form_data)
        except Exception:
            pass

        return forms

    def _extract_login_form(self, html: str, page_url: str) -> Optional[Dict]:
        """
        Extrait un formulaire de login du HTML
        """
        # Vérifier si la page contient un formulaire de login
        is_login = False
        for indicator in self.login_indicators:
            if indicator in html.lower():
                is_login = True
                break

        if not is_login:
            return None

        form_data = {
            'method': 'POST',
            'action': page_url,
            'fields': []
        }

        method_match = re.search(r'method=["\'](get|post)["\']', html, re.IGNORECASE)
        if method_match:
            form_data['method'] = method_match.group(1).upper()

        action_match = re.search(r'action=["\']([^"\']+)["\']', html, re.IGNORECASE)
        if action_match:
            action = action_match.group(1)
            if not action.startswith('http'):
                action = urllib.parse.urljoin(page_url, action)
            form_data['action'] = action

        input_pattern = r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>'
        for match in re.finditer(input_pattern, html, re.IGNORECASE):
            field_name = match.group(1)
            field_html = match.group(0)
            field_type = 'text'
            type_match = re.search(r'type=["\']([^"\']+)["\']', field_html, re.IGNORECASE)
            if type_match:
                field_type = type_match.group(1)
            form_data['fields'].append({'name': field_name, 'type': field_type})

        return form_data

    async def _test_login_form(self, form: Dict):
        """
        Teste un formulaire de login
        """
        action_url = form['action']

        # Vérifier si le formulaire envoie en HTTP
        if action_url.startswith('http://'):
            vuln = Vulnerability(
            id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
            name="Login Form Submits Over HTTP",
            description="Login form submits credentials over unencrypted HTTP",
            severity=Severity.CRITICAL,
            cvss=9.0,
            url=action_url,
            category='http_login',
            evidence=f"Form action: {action_url}",
            solution="Use HTTPS for all login forms",
            references=[]
            )
            self.vulnerabilities.append(vuln)

            # Vérifier les champs sensibles
            for field in form['fields']:
                field_name = field['name'].lower()
                for sensitive in self.sensitive_fields:
                    if sensitive in field_name:
                        # Vérifier que le champ est en HTTPS
                        if action_url.startswith('https://'):
                            # Vérifier le type du champ
                            if field['type'] != 'password' and 'password' in sensitive:
                                vuln = Vulnerability(
                                id=f"{self.wstg_id}-FIELD-{len(self.vulnerabilities)+1}",
                                name="Password Field Not Masked",
                                description=f"Password field '{field_name}' is not type='password'",
                                severity=Severity.MEDIUM,
                                cvss=5.0,
                                url=action_url,
                                category='unmasked_password',
                                evidence=f"Field '{field_name}' type='{field['type']}'",
                                solution="Use type='password' for password fields",
                                references=[]
                                )
                                self.vulnerabilities.append(vuln)
                                break

    async def _check_session_cookies(self):
        """
        Vérifie les cookies de session
        """
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(self.target), timeout=5)

            if 'set-cookie' in headers:
                cookies = headers['set-cookie']

                if 'secure' not in cookies.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-COOKIE-{len(self.vulnerabilities)+1}",
                    name="Session Cookie Without Secure Flag",
                    description="Session cookie missing Secure flag",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=self.target,
                    category='insecure_cookie',
                    evidence="Cookie missing Secure flag",
                    solution="Add Secure flag to all session cookies",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

                if 'httponly' not in cookies.lower():
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-HTTPONLY-{len(self.vulnerabilities)+1}",
                    name="Session Cookie Without HttpOnly Flag",
                    description="Session cookie missing HttpOnly flag",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='httponly_missing',
                    evidence="Cookie missing HttpOnly flag",
                    solution="Add HttpOnly flag to all session cookies",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur check cookies: {e}")

    async def _test_redirects(self):
        """
        Teste les redirections HTTP → HTTPS
        """
        if self.target.startswith('https://'):
            http_url = self.target.replace('https://', 'http://')

            try:
                response, status, headers = await self.http.get(http_url)

                if status in [301, 302, 307, 308]:
                    location = headers.get('location', '')
                    if 'https://' in location:
                        # Bonne redirection
                        pass
                    else:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-REDIR-{len(self.vulnerabilities)+1}",
                        name="HTTP to HTTPS Redirect Missing",
                        description="HTTP version does not redirect to HTTPS",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=http_url,
                        category='missing_redirect',
                        evidence=f"Status {status} redirects to {location}",
                        solution="Implement 301 redirect from HTTP to HTTPS",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                    # SYNTAX_FIXED: else:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
                        name="HTTP Site Still Accessible",
                        description="Site is still accessible over HTTP",
                        severity=Severity.CRITICAL,
                        cvss=9.0,
                        url=http_url,
                        category='http_accessible',
                        evidence=f"HTTP endpoint returns status {status}",
                        solution="Redirect all HTTP traffic to HTTPS",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception as e:
                pass

    async def _simulate_traffic_capture(self, vuln: Vulnerability) -> bool:
        """
        Simule une capture de trafic (conceptuelle)
        """
        # Dans un test réel, on utiliserait un sniffer
        # Ici on vérifie simplement si le formulaire est en HTTP
        return 'http://' in vuln.url

    def _extract_hostname(self, url: str) -> str:
        """
        Extrait le hostname de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.netloc or parsed.path
        if ':' in hostname:
            hostname = hostname.split(':')[0]
            return hostname

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans l'onglet 'Network'",
        "3. Effectuez une tentative de connexion",
        "4. Vérifiez l'URL de la requête (HTTP/HTTPS)",
        "5. Vérifiez les cookies (Secure, HttpOnly)",
        "6. Vérifiez la redirection HTTP → HTTPS"
        ],
        'tools': f"""
# Vérifier les en-têtes
curl -I {self.target}

# Vérifier la redirection HTTP
curl -I {self.target.replace('https://', 'http://')}

# Vérifier les cookies
curl -I {self.target} | grep -i set-cookie

# Vérifier SSL/TLS
openssl s_client -connect {self._extract_hostname(self.target)}:443 -tls1_2
        """
        }