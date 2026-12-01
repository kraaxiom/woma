# modules/sess/sess_07.py
"""
WSTG-SESS-07: Testing Session Timeout
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
import time
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_07(BaseModule):
    """
    Module de test du timeout de session
    Vérifie l'expiration automatique des sessions inactives
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing Session Timeout"
        self.wstg_id = "WSTG-SESS-07"
        self.description = "Test session timeout and expiration"

        # Délais de test (en secondes)
        self.test_delays = [300, 600, 1800, 3600, 7200, 86400] # 5min à 24h

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test du timeout de session
        """
        self.logger.info(f" Scan Session Timeout sur {self.target}")

        try:
            # 1. Obtenir une session
            session_cookie = await self._get_session()
            if not session_cookie:
                self.logger.info(" Impossible d'obtenir une session")
                return self.vulnerabilities

            # 2. Tester différents délais
            for delay in self.test_delays[:3]: # Tester 3 délais max
                await self._test_timeout(session_cookie, delay)

            # 3. Vérifier l'expiration absolue
            await self._test_absolute_timeout(session_cookie)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Utilisation de session expirée
        """
        self.logger.info(f" Exploitation Session Timeout sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'no_timeout':
                # Tenter d'utiliser une vieille session
                used = await self._attempt_old_session_use(vuln)

                if used:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _get_session(self) -> Optional[Dict]:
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
                    return {name: value}

        except Exception as e:
            self.logger.debug(f"Erreur obtention session: {e}")

        return None

    async def _test_timeout(self, session_cookie: Dict, delay: int):
        """
        Teste le timeout après un délai
        """
        # Attendre
        self.logger.info(f" Attente de {delay} secondes...")
        await asyncio.sleep(delay)

        # Tester la session
        protected_url = urllib.parse.urljoin(self.target, '/dashboard')
        response, status, headers = await self.http.get(
        protected_url,
        cookies=session_cookie
        )

        # Vérifier si toujours connecté
        if 'login' not in response.lower() and status == 200:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-TIMEOUT-{len(self.vulnerabilities)+1}",
            name="Excessive Session Timeout",
            description=f"Session still valid after {delay} seconds of inactivity",
            severity=Severity.HIGH,
            cvss=7.0,
            url=self.target,
            category='no_timeout',
            timeout=delay,
            evidence=f"Session active after {delay}s",
            solution="Implement session timeout of 15-30 minutes maximum",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_absolute_timeout(self, session_cookie: Dict):
        """
        Teste l'expiration absolue (même avec activité)
        """
        protected_url = urllib.parse.urljoin(self.target, '/dashboard')

        # Garder la session active
        for i in range(10):
            await asyncio.sleep(60) # 1 minute
            response, status, headers = await self.http.get(
            protected_url,
            cookies=session_cookie
            )

            if 'login' in response.lower():
                # Session expirée
                return

        # Si on arrive ici, la session est encore valide après 10 minutes d'activité
        vuln = Vulnerability(
        id=f"{self.wstg_id}-ABS-{len(self.vulnerabilities)+1}",
        name="No Absolute Session Timeout",
        description="Session never expires even with activity",
        severity=Severity.HIGH,
        cvss=7.5,
        url=self.target,
        category='no_absolute_timeout',
        evidence="Session still valid after extended activity",
        solution="Implement absolute session timeout (e.g., 8 hours maximum)",
        references=[]
        )
        self.vulnerabilities.append(vuln)

    async def _attempt_old_session_use(self, vuln: Vulnerability) -> bool:
        """
        Tente d'utiliser une vieille session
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
        "1. Connectez-vous au site",
        "2. Notez l'heure",
        "3. Laissez la session inactive (ne pas interagir)",
        "4. Revenez après 30 minutes",
        "5. Rafraîchissez la page",
        "6. Si toujours connecté, le timeout est trop long"
        ],
        'tools': f"""
# Tester avec différents délais
curl -b session_cookie {self.target}/dashboard
sleep 1800 # 30 minutes
curl -b session_cookie {self.target}/dashboard

# Vérifier l'expiration dans les cookies
curl -I {self.target} | grep -i set-cookie | grep -i expires
        """
        }
