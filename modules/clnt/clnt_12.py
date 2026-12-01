# modules/clnt/clnt_12.py
"""
WSTG-CLNT-12: Testing Browser Storage
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
import urllib.parse
import base64

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CLNT_12(BaseModule):
    """
    Module de test du stockage navigateur
    Détecte les données sensibles dans localStorage, sessionStorage
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing Browser Storage"
        self.wstg_id = "WSTG-CLNT-12"
        self.description = "Test localStorage, sessionStorage for sensitive data"

        # Patterns de stockage
        self.storage_patterns = [
        r'localStorage\.setItem\(["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']\)',
        r'sessionStorage\.setItem\(["\']([^"\']+)["\']\s*,\s*["\']([^"\']+)["\']\)',
        r'localStorage\[["\']([^"\']+)["\']\]\s*=\s*["\']([^"\']+)["\']',
        r'sessionStorage\[["\']([^"\']+)["\']\]\s*=\s*["\']([^"\']+)["\']'
        ]

        # Données sensibles
        self.sensitive_patterns = [
        (r'token', 'Authentication token'),
        (r'password', 'Password'),
        (r'passwd', 'Password'),
        (r'secret', 'Secret'),
        (r'key', 'API key'),
        (r'auth', 'Auth data'),
        (r'session', 'Session data'),
        (r'user', 'User data'),
        (r'email', 'Email'),
        (r'phone', 'Phone number'),
        (r'ssn', 'Social security number'),
        (r'credit', 'Credit card'),
        (r'jwt', 'JWT token')
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse du stockage navigateur
        """
        self.logger.info(f" Scan Browser Storage sur {self.target}")

        try:
            # 1. Analyser le JavaScript
            js_code, js_files = await self._collect_javascript()

            # 2. Chercher des stockages dans le code
            await self._analyze_storage_code(js_code, 'inline')

            # 3. Analyser les fichiers JS externes
            for js_url in js_files:
                await self._analyze_external_js(js_url)

                # 4. Vérifier les cookies
                await self._analyze_cookies()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Extraction de données stockées
        """
        self.logger.info(f" Exploitation Browser Storage sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'sensitive_storage':
                # L'exploitation nécessite un navigateur
                vuln.confirmed = True
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _collect_javascript(self) -> tuple:
        """
        Collecte tout le JavaScript de la page
        """
        js_files = []

        try:
            response, status, headers = await self.http.get(self.target)

            import re
            script_pattern = r'<script[^>]*src=["\']([^"\']+)["\']'
            js_matches = re.findall(script_pattern, response, re.IGNORECASE)

            for match in js_matches:
                if match.startswith('http'):
                    js_url = match
                else:
                    js_url = urllib.parse.urljoin(self.target, match)
                    js_files.append(js_url)

            return response, js_files

        except Exception as e:
            self.logger.debug(f"Erreur collecte JavaScript: {e}")
            return '', []

    async def _analyze_storage_code(self, js_code: str, source: str):
        """
        Analyse le code pour les stockages
        """
        for pattern in self.storage_patterns:
            matches = re.findall(pattern, js_code, re.IGNORECASE)
            for match in matches:
                if isinstance(match, tuple) and len(match) == 2:
                    key, value = match

                    # Vérifier si la clé ou la valeur est sensible
                    sensitive = []
                    for pattern, desc in self.sensitive_patterns:
                        if re.search(pattern, key, re.IGNORECASE) or re.search(pattern, value, re.IGNORECASE):
                            sensitive.append(desc)

                            if sensitive:
                                vuln = Vulnerability(
                                id=f"{self.wstg_id}-STORAGE-{len(self.vulnerabilities)+1}",
                                name="Sensitive Data in Browser Storage",
                                description=f"Potential sensitive data stored in {source}",
                                severity=Severity.HIGH,
                                cvss=7.5,
                                url=self.target,
                                category='sensitive_storage',
                                key=key,
                                value_preview=value[:50],
                                sensitive_types=sensitive,
                                evidence=f"Key: {key}, Value: {value[:100]}",
                                solution=self._get_storage_solution(),
                                references=[
                                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/12-Testing_Browser_Storage"
                                ]
                                )
                                self.vulnerabilities.append(vuln)

    async def _analyze_external_js(self, js_url: str):
        """
        Analyse un fichier JavaScript externe
        """
        try:
            response, status, headers = await self.http.get(js_url)
            if status == 200:
                await self._analyze_storage_code(response, f"external ({js_url})")
        except Exception as e:
            self.logger.debug(f"Erreur analyse JS externe {js_url}: {e}")

    async def _analyze_cookies(self):
        """
        Analyse les cookies pour les données sensibles
        """
        try:
            response, status, headers = await self.http.get(self.target)

            if 'set-cookie' in headers:
                cookies = headers['set-cookie']

                for pattern, desc in self.sensitive_patterns:
                    if re.search(pattern, cookies, re.IGNORECASE):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-COOKIE-{len(self.vulnerabilities)+1}",
                        name="Sensitive Data in Cookies",
                        description=f"Cookie may contain sensitive data: {desc}",
                        severity=Severity.MEDIUM,
                        cvss=5.0,
                        url=self.target,
                        category='sensitive_storage',
                        evidence=cookies[:200],
                        solution="Avoid storing sensitive data in cookies",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        except Exception as e:
            pass

    def _get_storage_solution(self) -> str:
        """
        Retourne la solution pour le stockage navigateur
        """
        return """
        Pour sécuriser le stockage navigateur:

        1. Éviter les données sensibles:
        - Ne pas stocker de mots de passe, tokens dans localStorage/sessionStorage
        - Utiliser des cookies HttpOnly pour les tokens d'authentification

        2. Si nécessaire:
        - Chiffrer les données avant stockage
        - Limiter la durée de vie
        - Nettoyer après utilisation

        3. Alternatives:
        - Cookies sécurisés (Secure, HttpOnly, SameSite)
        - Stockage côté serveur
        - Mémoire volatile uniquement

        4. Bonnes pratiques:
        - Vérifier régulièrement le stockage
        - Nettoyer à la déconnexion
        - Ne pas stocker d'informations identifiables

        5. Protection XSS:
        - Protéger contre les XSS qui peuvent voler le stockage
        - Utiliser Content Security Policy
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - Browser Storage",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans Application → Local Storage",
        "3. Examinez les clés et valeurs stockées",
        "4. Cherchez des données sensibles: tokens, mots de passe, emails",
        "5. Vérifiez aussi Session Storage et Cookies",
        "6. Testez si les données persistent après déconnexion"
        ],
        'tools': f"""
        # JavaScript pour inspecter le stockage
        console.log(localStorage);
        console.log(sessionStorage);
        console.log(document.cookie);

        # Vérifier la présence de données sensibles
        for(var i=0; i<localStorage.length; i++) {{
        var key = localStorage.key(i);
        console.log(key + ': ' + localStorage.getItem(key));
        }}
        """
        }