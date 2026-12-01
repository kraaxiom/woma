# modules/sess/sess_01.py
"""
WSTG-SESS-01: Testing for Session Management Schema
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import time
import hashlib
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_01(BaseModule):
    """
    Module de test du schéma de gestion de session
    Analyse la création, format et prédictibilité des identifiants de session
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Session Management Schema"
        self.wstg_id = "WSTG-SESS-01"
        self.description = "Test session management implementation and token predictability"

        # Cookies de session courants
        self.session_cookies = [
        'sessionid',
        'session_id',
        'session',
        'sid',
        'jsessionid',
        'phpsessid',
        'aspsessionid',
        'connect.sid',
        'laravel_session',
        'ci_session',
        'symfony',
        'django_session',
        'rails_session'
        ]

        # Patterns de session
        self.session_patterns = {
        'numeric': r'^\d+$',
        'hex': r'^[a-f0-9]+$',
        'base64': r'^[A-Za-z0-9+/=]+$',
        'jwt': r'^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$',
        'uuid': r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse du schéma de session
        """
        self.logger.info(f" Scan Session Schema sur {self.target}")

        try:
            # 1. Collecter les cookies de session
            cookies = await self._collect_session_cookies() or []
            self.logger.info(f" {len(cookies)} cookies de session trouvés")

            # 2. Analyser chaque cookie
            for cookie_name, cookie_value in cookies:
                await self._analyze_session_cookie(cookie_name, cookie_value)

            # 3. Tester la prédictibilité
            if len(cookies) >= 5:
                await self._test_session_predictability([c[1] for c in cookies])

            # 4. Vérifier le format du token
            if cookies:
                await self._analyze_token_format(cookies[0][1])

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Prédiction de sessions
        """
        self.logger.info(f" Exploitation Session Schema sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'predictable_session':
                # Tenter de prédire une session
                predicted = await self._attempt_session_prediction(vuln)

                if predicted:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _collect_session_cookies(self) -> List[tuple]:
        """
        Collecte les cookies de session
        """
        cookies = []

        try:
            response, status, headers = await self.http.get(self.target)

            if 'set-cookie' in headers:
                set_cookie = headers['set-cookie']
                for cookie_name in self.session_cookies:
                    if cookie_name in set_cookie.lower():
                        match = re.search(f'{cookie_name}=([^;]+)', set_cookie, re.IGNORECASE)
                        if match:
                            cookies.append((cookie_name, match.group(1)))

        except Exception as e:
            self.logger.debug(f"Erreur collecte cookies: {e}")

        # Si pas de cookies trouvés, essayer plusieurs endpoints en parallèle
        if not cookies:
            import asyncio

            login_endpoints = ['/login', '/userinfo.php', '/account/login']

            async def try_login(endpoint):
                try:
                    data = {'username': 'test', 'password': 'test'}
                    response, status, headers = await asyncio.wait_for(
                        self.http.post(urllib.parse.urljoin(self.target, endpoint), data=data),
                        timeout=5
                    )
                    if 'set-cookie' in headers:
                        for cookie_name in self.session_cookies:
                            if cookie_name in headers['set-cookie'].lower():
                                match = re.search(f'{cookie_name}=([^;]+)', headers['set-cookie'], re.IGNORECASE)
                                if match:
                                    cookies.append((cookie_name, match.group(1)))
                except Exception:
                    pass

            await asyncio.gather(*[try_login(ep) for ep in login_endpoints],
                                  return_exceptions=True)

        return cookies

    async def _analyze_session_cookie(self, cookie_name: str, cookie_value: str):
        """
        Analyse un cookie de session
        """
        issues = []

        # Vérifier la longueur
        if len(cookie_value) < 16:
            issues.append(f"Too short ({len(cookie_value)} chars)")

        # Vérifier le format
        format_issues = self._check_cookie_format(cookie_value)
        if format_issues:
            issues.extend(format_issues)

        # Vérifier l'entropie
        entropy = self._calculate_entropy(cookie_value)
        if entropy < 3.5:
            issues.append(f"Low entropy ({entropy:.2f})")

        if issues:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-COOKIE-{len(self.vulnerabilities)+1}",
                name="Weak Session Cookie Format",
                description=f"Session cookie '{cookie_name}' has weaknesses",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=self.target,
                category='weak_session_cookie',
                evidence=f"Issues: {', '.join(issues)}",
                solution="Use cryptographically secure random session IDs with sufficient length",
                references=[]
            )
            self.vulnerabilities.append(vuln)

    def _check_cookie_format(self, value: str) -> List[str]:
        """
        Vérifie le format du cookie
        """
        issues = []

        # Trop simple
        if value.isdigit():
            issues.append("Numeric only - predictable")

        # Trop peu de caractères uniques
        unique_chars = len(set(value))
        if unique_chars < 10:
            issues.append(f"Low character diversity ({unique_chars} unique chars)")

        # Format connu faible
        for pattern_name, pattern in self.session_patterns.items():
            if re.match(pattern, value, re.IGNORECASE):
                if pattern_name in ['numeric', 'hex'] and len(value) < 20:
                    issues.append(f"Format: {pattern_name} - potentially predictable")

        return issues

    def _calculate_entropy(self, value: str) -> float:
        """
        Calcule l'entropie d'une chaîne
        """
        import math
        from collections import Counter

        if not value:
            return 0

        freq = Counter(value)
        entropy = -sum((count / len(value)) * math.log2(count / len(value))
                       for count in freq.values())
        return entropy

    async def _test_session_predictability(self, session_ids: List[str]):
        """
        Teste la prédictibilité des IDs de session
        """
        if len(session_ids) < 3:
            return

        # Convertir en entiers si possible
        try:
            int_ids = [int(sid, 16) if re.match(r'^[a-f0-9]+$', sid) else int(sid)
                       for sid in session_ids if sid.isdigit() or re.match(r'^[a-f0-9]+$', sid)]

            if len(int_ids) >= 3:
                differences = [int_ids[i+1] - int_ids[i] for i in range(len(int_ids)-1)]
                if all(d == differences[0] for d in differences):
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-PREDICT-{len(self.vulnerabilities)+1}",
                        name="Predictable Session IDs",
                        description="Session IDs follow a predictable sequential pattern",
                        severity=Severity.CRITICAL,
                        cvss=9.0,
                        url=self.target,
                        category='predictable_session',
                        evidence=f"Session IDs: {', '.join(str(sid)[:10] for sid in int_ids[:5])}",
                        solution="Use cryptographically secure random session IDs",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)
                    return
        except Exception:
            pass

        # Vérifier si les IDs sont basés sur timestamp
        timestamps = []
        for sid in session_ids:
            try:
                if len(sid) == 10 and sid.isdigit():
                    timestamps.append(int(sid))
                elif len(sid) == 8 and re.match(r'^[a-f0-9]+$', sid):
                    timestamps.append(int(sid, 16))
            except Exception:
                continue

        if len(timestamps) >= 2:
            diffs = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            if all(0 < d < 10 for d in diffs):
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-TIME-{len(self.vulnerabilities)+1}",
                    name="Timestamp-Based Session IDs",
                    description="Session IDs appear to be based on timestamps",
                    severity=Severity.HIGH,
                    cvss=8.0,
                    url=self.target,
                    category='predictable_session',
                    evidence="Session IDs show timestamp patterns",
                    solution="Do not use predictable values like timestamps for session IDs",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _analyze_token_format(self, session_id: str):
        """
        Analyse le format du token
        """
        # Vérifier si c'est un JWT
        if re.match(self.session_patterns['jwt'], session_id):
            try:
                # Décoder le JWT (sans vérification)
                parts = session_id.split('.')
                if len(parts) == 3:
                    header = base64.b64decode(parts[0] + '==').decode()
                    payload = base64.b64decode(parts[1] + '==').decode()

                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-JWT-{len(self.vulnerabilities)+1}",
                    name="JWT Session Token",
                    description="Session uses JWT tokens",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=self.target,
                    category='jwt_session',
                    evidence=f"JWT header: {header[:100]}",
                    solution="Ensure JWT tokens are properly validated and have short expiration",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

                    # Vérifier le contenu du payload
                    if 'exp' in payload:
                        # Token avec expiration
                        pass

            except Exception as e:
                pass

    async def _attempt_session_prediction(self, vuln: Vulnerability) -> bool:
        """
        Tente de prédire un ID de session
        """
        # Simulation - retourne toujours False
        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Connectez-vous plusieurs fois et notez les IDs de session",
        "2. Comparez les IDs: sont-ils séquentiels?",
        "3. Analysez le format: longueur, caractères utilisés",
        "4. Décodez si base64: echo 'ID' | base64 -d",
        "5. Vérifiez si les IDs contiennent des timestamps",
        "6. Calculez l'entropie: python3 -c 'import math; from collections import Counter; v=\"ID\"; f=Counter(v); e=-sum((c/len(v))*math.log2(c/len(v)) for c in f.values()); print(e)'"
        ],
        'tools': f"""
# Collecter plusieurs IDs
for i in 1 2 3 4 5; do
        curl -I {self.target}/login -X POST -d "username=test&password=test" | grep -i set-cookie
done

# Analyser l'entropie
echo "SESSION_ID" | python3 -c "import sys, math; v=sys.stdin.read().strip(); from collections import Counter; f=Counter(v); e=-sum((c/len(v))*math.log2(c/len(v)) for c in f.values()); print(f'Entropie: {{e:.2f}}')"

# Décodeur base64
echo "SESSION_ID" | base64 -d 2>/dev/null

# Analyse JWT
echo "JWT_TOKEN" | cut -d. -f2 | base64 -d
        """
        }