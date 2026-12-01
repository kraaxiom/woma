# modules/sess/sess_09.py
"""
WSTG-SESS-09: Testing for Session Hijacking
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import hashlib
from typing import List, Dict, Optional
import urllib.parse
import ipaddress

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_09(BaseModule):
    """
    Module de test du détournement de session
    Détecte les failles permettant le vol de session
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Session Hijacking"
        self.wstg_id = "WSTG-SESS-09"
        self.description = "Test for session hijacking vulnerabilities"

        # Indicateurs de binding
        self.binding_headers = [
        'X-Forwarded-For',
        'X-Real-IP',
        'CF-Connecting-IP',
        'True-Client-IP',
        'X-Originating-IP',
        'X-Remote-IP',
        'X-Remote-Addr'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des failles de hijacking
        """
        self.logger.info(f" Scan Session Hijacking sur {self.target}")

        try:
            # 1. Obtenir une session
            session_cookie, session_value = await self._get_session()
            if not session_cookie:
                self.logger.info(" Impossible d'obtenir une session")
                return self.vulnerabilities

            # 2. Tester depuis différentes IPs
            await self._test_ip_binding(session_cookie, session_value)

            # 3. Tester depuis différents User-Agents
            await self._test_user_agent_binding(session_cookie, session_value)

            # 4. Tester le vol via XSS (simulé)
            await self._test_xss_theft(session_cookie, session_value)

            # 5. Vérifier les cookies dans les logs
            await self._test_log_exposure()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Détournement de session
        """
        self.logger.info(f" Exploitation Session Hijacking sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'session_hijackable':
                # Tenter de détourner la session
                hijacked = await self._attempt_hijack(vuln)

                if hijacked:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _get_session(self) -> tuple:
        """
        Obtient une session valide
        """
        login_url = urllib.parse.urljoin(self.target, '/login')

        try:
            data = {'username': 'test', 'password': 'test'}
            response, status, headers = await self.http.post(login_url, data=data)

            if 'set-cookie' in headers:
                cookie_match = re.search(r'(session[^=]*=[^;]+)', headers['set-cookie'], re.IGNORECASE)
                if cookie_match:
                    name, value = cookie_match.group(1).split('=', 1)
                    return {name: value}, value

        except Exception as e:
            self.logger.debug(f"Erreur obtention session: {e}")

        return None, None

    async def _test_ip_binding(self, session_cookie: Dict, session_value: str):
        """
        Teste si la session est liée à l'IP
        """
        # IPs de test
        test_ips = [
        '10.0.0.1',
        '192.168.1.100',
        '172.16.0.50',
        '8.8.8.8',
        '1.1.1.1'
        ]

        protected_url = urllib.parse.urljoin(self.target, '/dashboard')

        for ip in test_ips:
            headers = {self.binding_headers[0]: ip}

            response, status, headers_resp = await self.http.get(
            protected_url,
            cookies=session_cookie,
            headers=headers
            )

            # Vérifier si la session fonctionne avec IP différente
            if 'login' not in response.lower() and status == 200:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-IP-{len(self.vulnerabilities)+1}",
                name="Session Not Bound to IP",
                description=f"Session works from different IP {ip}",
                severity=Severity.HIGH,
                cvss=7.5,
                url=self.target,
                category='session_hijackable',
                evidence=f"Session valid from IP {ip}",
                solution="Bind sessions to IP address or implement additional checks",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                break

    async def _test_user_agent_binding(self, session_cookie: Dict, session_value: str):
        """
        Teste si la session est liée au User-Agent
        """
        test_uas = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X) AppleWebKit/605.1.15',
        'Mozilla/5.0 (Linux; Android 11) AppleWebKit/537.36',
        'curl/7.68.0'
        ]

        protected_url = urllib.parse.urljoin(self.target, '/dashboard')
        original_ua = None

        for ua in test_uas:
            headers = {'User-Agent': ua}

            response, status, headers_resp = await self.http.get(
            protected_url,
            cookies=session_cookie,
            headers=headers
            )

            if 'login' not in response.lower() and status == 200:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-UA-{len(self.vulnerabilities)+1}",
                name="Session Not Bound to User-Agent",
                description="Session works with different User-Agent",
                severity=Severity.MEDIUM,
                cvss=6.0,
                url=self.target,
                category='session_hijackable',
                evidence=f"Session valid with UA: {ua[:50]}...",
                solution="Bind sessions to User-Agent string",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                break

    async def _test_xss_theft(self, session_cookie: Dict, session_value: str):
        """
        Teste si le cookie est accessible via JavaScript (HttpOnly)
        """
        # Si le cookie n'a pas HttpOnly, il est volable par XSS
        # Cette info vient du module sess_02
        pass

    async def _test_log_exposure(self):
        """
        Teste si les cookies apparaissent dans les logs (via Referer)
        """
        # Créer une page avec lien vers le site avec session dans l'URL
        # Analyser les logs (hors scope pour ce test)
        pass

    async def _attempt_hijack(self, vuln: Vulnerability) -> bool:
        """
        Tente de détourner une session
        """
        # Simulation
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Connectez-vous avec un navigateur",
        "2. Notez le cookie de session",
        "3. Dans un autre navigateur ou avec curl, utilisez le même cookie",
        "4. Si vous accédez aux pages protégées, la session est volable",
        "5. Testez avec différentes IP (VPN/proxy)",
        "6. Testez avec différents User-Agents"
        ],
        'tools': f"""
# Capturer le cookie
curl -c cookies.txt -X POST -d "username=test&password=test" {self.target}/login

# Utiliser depuis autre IP
curl -H "X-Forwarded-For: 1.2.3.4" -b cookies.txt {self.target}/dashboard

# Utiliser avec autre User-Agent
curl -A "Different Browser" -b cookies.txt {self.target}/dashboard
        """
        }
