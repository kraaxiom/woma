# modules/sess/sess_04.py
"""
WSTG-SESS-04: Testing for Exposed Session Variables
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import urllib.parse
from typing import List, Dict, Optional

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_04(BaseModule):
    """
    Module de test des variables de session exposées
    Détecte les fuites d'informations de session dans URLs, logs, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Exposed Session Variables"
        self.wstg_id = "WSTG-SESS-04"
        self.description = "Test for session variables exposed in URLs, logs, or responses"

        # Patterns de session
        self.session_patterns = [
        (r'session[_-]?id[=:][^&\s"\']+', 'Session ID'),
        (r'jsessionid[=:][^&\s"\']+', 'JSESSIONID'),
        (r'phpsessid[=:][^&\s"\']+', 'PHPSESSID'),
        (r'aspsessionid[=:][^&\s"\']+', 'ASPSESSIONID'),
        (r'sid[=:][^&\s"\']+', 'Session ID'),
        (r'token[=:][^&\s"\']+', 'Token'),
        (r'auth[=:][^&\s"\']+', 'Auth token'),
        (r'bearer[=:\s][^&\s"\']+', 'Bearer token'),
        (r'apikey[=:][^&\s"\']+', 'API Key'),
        (r'api[_-]key[=:][^&\s"\']+', 'API Key')
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Recherche de variables de session exposées
        """
        self.logger.info(f" Scan Exposed Session Variables sur {self.target}")

        try:
            # 1. Analyser l'URL principale
            await self._analyze_url(self.target)

            # 2. Crawler pour trouver d'autres URLs
            pages = await self._crawl_site()
            for page in pages:
                await self._analyze_url(page)

            # 3. Analyser le HTML et JavaScript
            await self._analyze_content()

            # 4. Vérifier les redirections
            await self._test_redirects()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Capture de tokens exposés
        """
        self.logger.info(f" Exploitation Exposed Session Variables sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'exposed_token':
                # Tenter d'utiliser le token trouvé
                used = await self._attempt_use_token(vuln)

                if used:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _analyze_url(self, url: str):
        """
        Analyse une URL pour les variables de session
        """
        for pattern, name in self.session_patterns:
            matches = re.findall(pattern, url, re.IGNORECASE)
            for match in matches:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-URL-{len(self.vulnerabilities)+1}",
                name="Session Variable Exposed in URL",
                description=f"{name} found in URL: {match[:50]}",
                severity=Severity.HIGH,
                cvss=7.0,
                url=url,
                category='exposed_token',
                token_type=name,
                token_value=match[:50],
                evidence=f"Found in URL: {match}",
                solution="Never include session tokens in URLs. Use cookies instead.",
                references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _crawl_site(self, max_pages: int = 30) -> List[str]:
        """
        Explore le site pour trouver des pages
        """
        pages = [self.target]
        visited = set()
        from urllib.parse import urljoin

        while pages and len(visited) < max_pages:
            url = pages.pop(0)
            if url in visited:
                continue

            try:
                response, status, headers = await self.http.get(url)
                visited.add(url)

                # Extraire les liens
                links = re.findall(r'href=["\'](.*?)["\']', response, re.IGNORECASE)

                for link in links:
                    if link.startswith('http'):
                        full_url = link
                    elif link.startswith('/'):
                        full_url = urljoin(self.target, link)
                    else:
                        continue

                    if full_url not in visited and full_url not in pages:
                        if self.target.split('//')[1].split('/')[0] in full_url:
                            pages.append(full_url)

            except Exception as e:
                continue

        return list(visited)

    async def _analyze_content(self):
        """
        Analyse le contenu HTML et JavaScript
        """
        try:
            response, status, headers = await self.http.get(self.target)

            for pattern, name in self.session_patterns:
                matches = re.findall(pattern, response, re.IGNORECASE)
                for match in matches[:5]: # Limiter
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-CONTENT-{len(self.vulnerabilities)+1}",
                    name="Session Variable Exposed in Page Content",
                    description=f"{name} found in page source: {match[:50]}",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='exposed_token',
                    token_type=name,
                    token_value=match[:50],
                    evidence=f"Found in HTML/JS: {match}",
                    solution="Remove sensitive tokens from client-side code",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur analyse contenu: {e}")

    async def _test_redirects(self):
        """
        Teste les redirections pour les fuites de session
        """
        try:
            response, status, headers = await self.http.get(self.target)

            if 'location' in headers:
                location = headers['location']

                for pattern, name in self.session_patterns:
                    if re.search(pattern, location, re.IGNORECASE):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-REDIR-{len(self.vulnerabilities)+1}",
                        name="Session Variable Exposed in Redirect",
                        description=f"{name} found in redirect URL",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=self.target,
                        category='exposed_token',
                        token_type=name,
                        token_value=location[:50],
                        evidence=f"Redirect URL: {location}",
                        solution="Remove session tokens from redirect URLs",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _attempt_use_token(self, vuln: Vulnerability) -> bool:
        """
        Tente d'utiliser un token exposé
        """
        # Extraire le token de l'evidence
        token_match = re.search(r'[a-f0-9]{32,}|[A-Za-z0-9+/=]{40,}', vuln.evidence)
        if not token_match:
            return False

        token = token_match.group(0)

        try:
            # Tester le token
            req_headers = {'Authorization': f'Bearer {token}'}
            response, status, headers = await self.http.get(self.target, headers=req_headers)

            return status == 200
        except:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans l'onglet 'Network'",
        "3. Naviguez sur le site",
        "4. Examinez chaque requête pour des tokens dans:",
        " - L'URL (paramètres)",
        " - Les en-têtes",
        " - Le corps de la requête",
        "5. Inspectez le code source (Ctrl+U)",
        "6. Cherchez des tokens dans les commentaires"
        ],
        'tools': f"""
# Chercher dans les URLs
grep -oE 'session[_-]?id=[^&"]+' urls.txt

# Chercher dans les en-têtes
curl -I {self.target} | grep -i token

# Analyser le JavaScript
curl {self.target} | grep -E '(token|apikey|session)[=:]'

# Vérifier les redirections
curl -I {self.target} | grep -i location
        """
        }
