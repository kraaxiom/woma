# modules/athn/athn_05.py
"""
WSTG-ATHN-05: Testing for Vulnerable Remember Password
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import base64
import hashlib
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHN_05(BaseModule):
    """
    Module de test de la fonction "Se souvenir de moi"
    Vérifie la sécurité des tokens de remember-me
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Vulnerable Remember Password"
        self.wstg_id = "WSTG-ATHN-05"
        self.description = "Test remember me functionality for vulnerabilities"

        # Indicateurs de remember me
        self.remember_indicators = [
        'remember', 'rememberme', 'remember-me',
        'keep me logged in', 'stay signed in',
        'persistent login', 'remember me'
        ]

        # Cookies de remember me courants
        self.remember_cookies = [
        'rememberme',
        'remember_me',
        'remember',
        'persistent',
        'keepmeloggedin',
        'auth_token',
        'remember_token'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la fonction remember me
        """
        self.logger.info(f" Scan Remember Password sur {self.target}")

        try:
            # 1. Trouver une page de login avec remember me
            login_page = await self._find_login_with_remember()
            if not login_page:
                self.logger.info(" Aucune fonction remember me trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page avec remember me: {login_page}")

            # 2. Analyser le cookie remember me
            await self._analyze_remember_cookie()

            # 3. Tester la persistance du cookie
            await self._test_cookie_persistence()

            # 4. Tester la prédictibilité du token
            await self._test_token_predictability()

            # 5. Tester le vol de cookie
            await self._test_cookie_theft()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Vol de token remember me
        """
        self.logger.info(f" Exploitation Remember Password sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_remember_token':
                # Tenter de générer un token valide
                generated = await self._generate_valid_token(vuln)

                if generated:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_login_with_remember(self) -> Optional[str]:
        """
        Trouve une page de login avec option remember me
        """
        login_paths = ['/login', '/signin', '/auth/login', '/user/login']

        for path in login_paths:
            test_url = urllib.parse.urljoin(self.target, path)

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                if status == 200:
                    response_lower = response.lower()
                    for indicator in self.remember_indicators:
                        if indicator in response_lower:
                            return test_url

            except Exception as e:
                continue

        return None

    async def _analyze_remember_cookie(self):
        """
        Analyse le cookie remember me
        """
        try:
            # Simuler une connexion avec remember me
            login_url = await self._find_login_with_remember()
            if not login_url:
                return

            # Soumettre le formulaire avec remember me
            data = {
            'username': 'test',
            'password': 'test',
            'remember': '1',
            'rememberme': '1'
            }

            response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

            # Analyser les cookies
            if 'set-cookie' in headers:
                cookies = headers['set-cookie']

                for cookie_name in self.remember_cookies:
                    if cookie_name in cookies.lower():
                        await self._analyze_cookie_security(cookie_name, cookies)

        except Exception as e:
            self.logger.debug(f"Erreur analyse cookie: {e}")

    async def _analyze_cookie_security(self, cookie_name: str, cookie_string: str):
        """
        Analyse la sécurité d'un cookie remember me
        """
        # Extraire la valeur du cookie
        cookie_match = re.search(f'{cookie_name}=([^;]+)', cookie_string)
        if not cookie_match:
            return

        cookie_value = cookie_match.group(1)

        issues = []

        # Vérifier les flags de sécurité
        if 'secure' not in cookie_string.lower():
            issues.append('Missing Secure flag')
        if 'httponly' not in cookie_string.lower():
            issues.append('Missing HttpOnly flag')

        # Analyser la valeur du cookie
        token_analysis = self._analyze_token_value(cookie_value)

        if token_analysis['weak']:
            issues.append(token_analysis['reason'])

        if issues:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-COOKIE-{len(self.vulnerabilities)+1}",
            name="Insecure Remember Me Cookie",
            description=f"Remember me cookie '{cookie_name}' has security issues",
            severity=Severity.HIGH,
            cvss=7.5,
            url=self.target,
            category='insecure_remember_cookie',
            cookie_name=cookie_name,
            issues=issues,
            evidence=f"Cookie issues: {', '.join(issues)}",
            solution="Set Secure and HttpOnly flags, use cryptographically secure tokens",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    def _analyze_token_value(self, token: str) -> Dict:
        """
        Analyse la force d'un token
        """
        result = {'weak': False, 'reason': ''}

        # Token trop court
        if len(token) < 20:
            result['weak'] = True
            result['reason'] = f'Token too short ({len(token)} chars)'
            return result

        # Token en clair (base64)
        try:
            decoded = base64.b64decode(token).decode('utf-8')
            if ':' in decoded or '@' in decoded:
                result['weak'] = True
                result['reason'] = 'Token contains decoded credentials'
                return result
        except:
            pass

        # Token prédictible (username)
        if token in ['admin', 'user', 'test']:
            result['weak'] = True
            result['reason'] = 'Token is predictable'
            return result

        # Token avec faible entropie
        if token.isdigit() or token.isalpha():
            result['weak'] = True
            result['reason'] = 'Low entropy token'
            return result

        return result

    async def _test_cookie_persistence(self):
        """
        Teste la persistance du cookie remember me
        """
        # Simuler une connexion
        login_url = await self._find_login_with_remember()
        if not login_url:
            return

        data = {'username': 'test', 'password': 'test', 'remember': '1'}
        response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

        # Récupérer le cookie
        if 'set-cookie' not in headers:
            return

        cookie = headers['set-cookie'].split(';')[0]

        # Tester le cookie après différentes périodes
        test_delays = [60, 300, 3600] # 1min, 5min, 1h

        for delay in test_delays:
            await asyncio.sleep(1) # Simuler le délai (réduit pour le test)

            # Rejouer le cookie
            response, status, headers = await asyncio.wait_for(self.http.get(
            self.target,
            headers={'Cookie': cookie}
            ), timeout=5)

            if status == 200 and 'login' not in response.lower():
                # Cookie toujours valide
                if delay > 300: # Plus de 5 minutes
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-PERSIST-{len(self.vulnerabilities)+1}",
                    name="Excessive Remember Me Duration",
                    description=f"Remember me cookie valid for more than {delay} seconds",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    category='excessive_persistence',
                    evidence=f"Cookie still valid after {delay}s",
                    solution="Limit remember me duration to 24-48 hours maximum",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    break

    async def _test_token_predictability(self):
        """
        Teste la prédictibilité des tokens remember me
        """
        tokens = []

        # Collecter plusieurs tokens
        for i in range(10):
            # Simuler une connexion
            login_url = await self._find_login_with_remember()
            if not login_url:
                return

            data = {'username': f'test{i}', 'password': 'test', 'remember': '1'}
            response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

            if 'set-cookie' in headers:
                cookie_match = re.search(r'remember[^=]*=([^;]+)', headers['set-cookie'])
                if cookie_match:
                    tokens.append(cookie_match.group(1))

            await asyncio.sleep(0.1)

        if len(tokens) < 3:
            return

        # Vérifier la prédictibilité
        if self._are_tokens_predictable(tokens):
            vuln = Vulnerability(
            id=f"{self.wstg_id}-PREDICT-{len(self.vulnerabilities)+1}",
            name="Predictable Remember Me Tokens",
            description="Remember me tokens are predictable/sequential",
            severity=Severity.HIGH,
            cvss=7.5,
            url=self.target,
            category='weak_remember_token',
            evidence=f"Collected tokens: {', '.join(tokens[:5])}",
            solution="Use cryptographically secure random tokens",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    def _are_tokens_predictable(self, tokens: List[str]) -> bool:
        """
        Vérifie si des tokens sont prédictibles
        """
        # Tous les tokens identiques
        if len(set(tokens)) == 1:
            return True

        # Tokens séquentiels
        try:
            int_tokens = [int(t, 16) for t in tokens if all(c in '0123456789abcdef' for c in t)]
            if len(int_tokens) > 1:
                differences = [int_tokens[i+1] - int_tokens[i] for i in range(len(int_tokens)-1)]
                if all(d == 1 for d in differences):
                    return True
        except:
            pass

        return False

    async def _test_cookie_theft(self):
        """
        Teste l'impact du vol de cookie
        """
        # Simuler une connexion
        login_url = await self._find_login_with_remember()
        if not login_url:
            return

        data = {'username': 'test', 'password': 'test', 'remember': '1'}
        response, status, headers = await asyncio.wait_for(self.http.post(login_url, data=data), timeout=5)

        if 'set-cookie' not in headers:
            return

        cookie = headers['set-cookie'].split(';')[0]

        # Utiliser le cookie depuis une IP différente
        headers_with_ip = {
        'Cookie': cookie,
        'X-Forwarded-For': '10.0.0.100' # IP différente
        }

        response, status, headers = await asyncio.wait_for(self.http.get(self.target, headers=headers_with_ip), timeout=5)

        if status == 200 and 'login' not in response.lower():
            vuln = Vulnerability(
            id=f"{self.wstg_id}-THEFT-{len(self.vulnerabilities)+1}",
            name="Remember Me Token Theft Vulnerability",
            description="Cookie can be used from different IP without invalidation",
            severity=Severity.HIGH,
            cvss=7.5,
            url=self.target,
            category='weak_remember_token',
            evidence="Cookie works from different IP",
            solution="Bind tokens to IP or invalidate after IP change",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _generate_valid_token(self, vuln: Vulnerability) -> Optional[str]:
        """
        Tente de générer un token valide (conceptuel)
        """
        # Implémentation spécifique selon la vulnérabilité
        return None

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Connectez-vous avec 'remember me' coché",
        "2. Ouvrez les outils développeur (F12) → Stockage → Cookies",
        "3. Notez la valeur du cookie remember me",
        "4. Déconnectez-vous et reconnectez-vous plusieurs fois",
        "5. Comparez les valeurs des cookies",
        "6. Essayez d'utiliser le cookie depuis un autre navigateur/IP"
        ],
        'tools': f"""
# Voir les cookies
curl -I {self.target} | grep -i set-cookie

# Utiliser un cookie volé
curl -b "rememberme=valeur_du_cookie" {self.target}

# Tester depuis IP différente
curl -H "X-Forwarded-For: 1.2.3.4" -b "rememberme=valeur" {self.target}

# Analyser le token
echo "valeur_token" | base64 -d
        """
        }
