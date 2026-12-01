# modules/clnt/clnt_04.py
"""
WSTG-CLNT-04: Testing for Client-side URL Redirect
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

class WSTG_CLNT_04(BaseModule):
    """
    Module de test des redirections côté client
    Détecte les ouvertures de redirection vulnérables
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Client-side URL Redirect"
        self.wstg_id = "WSTG-CLNT-04"
        self.description = "Test for client-side redirect vulnerabilities (open redirect)"

        # Paramètres de redirection courants
        self.redirect_params = [
        'redirect',
        'url',
        'next',
        'return',
        'returnUrl',
        'return_to',
        'returnurl',
        'goto',
        'forward',
        'redir',
        'redirect_to',
        'redirectUrl',
        'out',
        'view',
        'dir',
        'location',
        'link',
        'target',
        'r',
        'u'
        ]

        # URLs de test
        self.test_urls = [
        'http://evil.com',
        'https://evil.com',
        '//evil.com',
        '///evil.com',
        'https://evil.com@google.com',
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'ftp://evil.com',
        '//google.com@evil.com'
        ]

        # Patterns de redirection
        self.redirect_patterns = [
        r'window\.location\s*=',
        r'window\.location\.href\s*=',
        r'location\.href\s*=',
        r'document\.location\s*=',
        r'document\.location\.href\s*=',
        r'window\.open\s*\(',
        r'location\.replace\s*\(',
        r'location\.assign\s*\(',
        r'<meta[^>]*http-equiv=["\']refresh["\'][^>]*content=["\'][^>]*url='
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des redirections vulnérables
        """
        self.logger.info(f" Scan Client-side Redirect sur {self.target}")

        try:
            # 1. Trouver les paramètres de redirection
            redirect_params = await self._find_redirect_parameters()
            self.logger.info(f" {len(redirect_params)} paramètres de redirection trouvés")

            # 2. Tester chaque paramètre
            for param_info in redirect_params:
                await self._test_redirect_parameter(param_info)

            # 3. Analyser le JavaScript pour les redirections
            await self._analyze_redirect_patterns()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Création d'URL malveillante
        """
        self.logger.info(f" Exploitation Client-side Redirect sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'open_redirect':
                # Générer une URL malveillante
                malicious_url = self._generate_malicious_url(vuln)

                vuln.confirmed = True
                vuln.malicious_url = malicious_url
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

        return confirmed

    async def _find_redirect_parameters(self) -> List[Dict]:
        """
        Trouve les paramètres de redirection potentiels
        """
        params = []

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # Chercher dans les liens
            links = re.findall(r'href=["\']([^"\']+)["\']', response)

            for link in links:
                if '?' in link:
                    base, query = link.split('?', 1)
                    for param in query.split('&'):
                        if '=' in param:
                            name, value = param.split('=', 1)
                            if name in self.redirect_params:
                                params.append({
                                'url': urllib.parse.urljoin(self.target, base),
                                'parameter': name,
                                'original_value': urllib.parse.unquote(value),
                                'type': 'link'
                                })

            # Chercher dans les formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for field in form['fields']:
                    if field['name'] in self.redirect_params:
                        params.append({
                        'url': form['action'],
                        'method': form['method'],
                        'parameter': field['name'],
                        'type': 'form',
                        'form_data': form
                        })

        except Exception as e:
            self.logger.debug(f"Erreur recherche paramètres: {e}")

        return params

    async def _test_redirect_parameter(self, param_info: Dict):
        """
        Teste un paramètre de redirection
        """
        url = param_info['url']
        param = param_info['parameter']
        method = param_info.get('method', 'GET')

        for test_url in self.test_urls:
            try:
                encoded_url = urllib.parse.quote(test_url)

                if method.upper() == 'GET':
                    separator = '&' if '?' in url else '?'
                    test_full_url = f"{url}{separator}{param}={encoded_url}"
                    response, status, headers = await asyncio.wait_for(self.http.get(test_full_url), timeout=5)
                else:
                    data = {param: test_url}
                    response, status, headers = await asyncio.wait_for(self.http.post(url, data=data), timeout=5)

                # Vérifier si la redirection est effectuée
                if self._is_redirect_successful(headers, response, test_url):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-REDIR-{len(self.vulnerabilities)+1}",
                    name="Open Redirect Vulnerability",
                    description=f"Parameter '{param}' allows redirect to arbitrary URLs",
                    severity=Severity.HIGH,
                    cvss=7.5,
                    url=url,
                    parameter=param,
                    test_url=test_url,
                    evidence=f"Redirect to {test_url} accepted",
                    solution=self._get_redirect_solution(),
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/04-Testing_for_Client-side_URL_Redirect"
                    ]
                    )
                    self.vulnerabilities.append(vuln)
                    break

            except Exception as e:
                continue

    def _is_redirect_successful(self, headers: Dict, response: str, test_url: str) -> bool:
        """
        Vérifie si une redirection a réussi
        """
        # Vérifier les en-têtes de redirection
        if 'location' in headers:
            location = headers['location']
            if test_url in location or 'evil.com' in location:
                return True

        # Vérifier les redirections JavaScript
        if 'window.location' in response and 'evil.com' in response:
            return True

        # Vérifier les méta-redirections
        if '<meta' in response and 'url=' in response.lower() and 'evil.com' in response:
            return True

        return False

    async def _analyze_redirect_patterns(self):
        """
        Analyse le JavaScript pour les patterns de redirection
        """
        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            for pattern in self.redirect_patterns:
                matches = re.findall(pattern, response, re.IGNORECASE)
                if matches:
                    for match in matches[:3]:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-PATTERN-{len(self.vulnerabilities)+1}",
                        name="Client-side Redirect Pattern Found",
                        description=f"Found redirect pattern: {pattern}",
                        severity=Severity.INFO,
                        cvss=0.0,
                        url=self.target,
                        category='redirect_pattern',
                        pattern=pattern,
                        evidence=match[:100],
                        solution="Ensure redirect URLs are validated",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur analyse patterns: {e}")

    def _generate_malicious_url(self, vuln: Vulnerability) -> str:
        """
        Génère une URL malveillante pour l'exploitation
        """
        base = vuln.url.split('?')[0]
        param = vuln.parameter
        evil_url = 'http://evil.com/phishing'

        return f"{base}?{param}={urllib.parse.quote(evil_url)}"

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
                if name_match:
                    fields.append({'name': name_match.group(1)})

            forms.append({
            'action': action_match.group(1) if action_match else self.target,
            'method': method_match.group(1).upper() if method_match else 'GET',
            'fields': fields
            })

        return forms

    def _get_redirect_solution(self) -> str:
        """
        Retourne la solution pour les open redirect
        """
        return """
        Pour corriger les redirections ouvertes:

        1. Liste blanche des URLs:
        - N'autoriser que les domaines de confiance
        - Valider que l'URL commence par https://votre-domaine.com

        2. Utiliser des identifiants indirects:
        - Au lieu de ?url=http://evil.com, utiliser ?page_id=123
        - Mapper les IDs vers des URLs côté serveur

        3. Validation stricte:
        - Rejeter les URLs avec des protocoles dangereux (javascript:, data:)
        - Vérifier que l'URL ne contient pas d'autres URLs
        - Valider le format (pas de @, pas de //)

        4. Redirection côté serveur:
        - Éviter les redirections côté client
        - Utiliser des redirections HTTP 302/301

        5. Token CSRF:
        - Ajouter un token pour les redirections sensibles
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - Open Redirect",
        'steps': [
        f"1. Accédez à: {vuln.url}",
        f"2. Testez le paramètre {vuln.parameter} avec: http://evil.com",
        "3. Si vous êtes redirigé vers evil.com, la vulnérabilité est confirmée",
        "4. Testez aussi: //evil.com, https://evil.com@google.com",
        "5. Testez javascript:alert(1)"
        ],
        'tools': f"""
        # Test simple
        curl -I "{vuln.url}?{vuln.parameter}=http://evil.com"

        # Test bypass
        curl -I "{vuln.url}?{vuln.parameter}=//evil.com"

        # Test javascript
        curl -I "{vuln.url}?{vuln.parameter}=javascript:alert(1)"

        # Test double URL
        curl -I "{vuln.url}?{vuln.parameter}=http://evil.com@google.com"
        """
        }
