# modules/clnt/clnt_10.py
"""
WSTG-CLNT-10: Testing WebSockets
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
import urllib.parse
import asyncio
import websockets

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CLNT_10(BaseModule):
    """
    Module de test des WebSockets
    Détecte les vulnérabilités dans les connexions WebSocket
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing WebSockets"
        self.wstg_id = "WSTG-CLNT-10"
        self.description = "Test WebSocket implementations for vulnerabilities"

        # Patterns WebSocket
        self.websocket_patterns = [
        r'new WebSocket\(["\']([^"\']+)["\']\)',
        r'WebSocket\(["\']([^"\']+)["\']\)',
        r'ws\.connect\(["\']([^"\']+)["\']\)',
        r'io\(["\']([^"\']+)["\']\)',
        r'SockJS\(["\']([^"\']+)["\']\)',
        r'wss?://[^\s"\']+'
        ]

        # Payloads de test
        self.test_payloads = [
        '<script>alert(1)</script>',
        '{ "command": "id" }',
        '../../../../etc/passwd',
        '{"type":"ping"}',
        '{"action":"subscribe","channel":"admin"}'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des WebSockets
        """
        self.logger.info(f" Scan WebSockets sur {self.target}")

        try:
            # 1. Trouver les endpoints WebSocket
            websocket_urls = await self._find_websockets()
            self.logger.info(f" {len(websocket_urls)} WebSockets trouvés")

            # 2. Tester chaque WebSocket
            for ws_url in websocket_urls:
                await self._test_websocket(ws_url)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Injection dans WebSocket
        """
        self.logger.info(f" Exploitation WebSockets sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'websocket_vuln':
                # Tenter une injection avancée
                injected = await self._attempt_websocket_injection(vuln)

                if injected:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _find_websockets(self) -> List[str]:
        """
        Trouve les URLs WebSocket
        """
        websockets = []

        try:
            response, status, headers = await self.http.get(self.target)

            for pattern in self.websocket_patterns:
                matches = re.findall(pattern, response, re.IGNORECASE)
                for match in matches:
                    # Convertir en URL absolue si nécessaire
                    if match.startswith('/'):
                        # Déterminer le protocole (ws/wss)
                        protocol = 'wss' if self.target.startswith('https') else 'ws'
                        domain = self._extract_domain(self.target)
                        full_url = f"{protocol}://{domain}{match}"
                        websockets.append(full_url)
                    else:
                        websockets.append(match)

        except Exception as e:
            self.logger.debug(f"Erreur recherche WebSockets: {e}")

        return list(set(websockets))

    async def _test_websocket(self, ws_url: str):
        """
        Teste un endpoint WebSocket
        """
        proxy, allowed = self._websocket_proxy()
        if not allowed:
            self.logger.warning(f"WebSocket {ws_url} non testé : proxy d'anonymat injoignable "
                                f"(proxy.fail_closed) — l'IP réelle ne doit pas être exposée.")
            return
        try:
            # Tenter une connexion (via Tor si l'anonymat est activé)
            async with websockets.connect(ws_url, open_timeout=5, proxy=proxy) as ws:
                # Tester différents payloads
                for payload in self.test_payloads:
                    try:
                        await ws.send(payload)
                        response = await asyncio.wait_for(ws.recv(), timeout=2)

                        # Analyser la réponse
                        issues = self._analyze_websocket_response(response, payload)

                        if issues:
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-WS-{len(self.vulnerabilities)+1}",
                            name="WebSocket Vulnerability",
                            description=f"WebSocket endpoint {ws_url} responds to malicious payloads",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=ws_url,
                            category='websocket_vuln',
                            payload=payload[:100],
                            response_issues=issues,
                            evidence=f"Issues: {', '.join(issues)}",
                            solution=self._get_websocket_solution(),
                            references=[
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/10-Testing_WebSockets"
                            ]
                            )
                            self.vulnerabilities.append(vuln)
                            break

                    except asyncio.TimeoutError:
                        continue

        except Exception as e:
            self.logger.debug(f"Erreur test WebSocket {ws_url}: {e}")

    def _websocket_proxy(self):
        """Proxy à utiliser pour les connexions WebSocket : (url_proxy, autorisé).

        La connexion WebSocket ne passe pas par le client HTTP de WOMA : on lui
        applique donc la même politique d'anonymat que ce client
        (core/secure_http_client.py) :
          - anonymat désactivé       → connexion directe (None, et jamais le
                                       proxy système implicite de websockets) ;
          - proxy Tor joignable      → via ce proxy, schéma socks5h:// pour que
                                       le nom de la cible soit résolu par Tor
                                       (avec socks5://, websockets résout en
                                       local : fuite DNS) ;
          - proxy injoignable        → refus si fail_closed, sinon direct."""
        px = self.config.get('proxy', {})
        if not px.get('enabled', False):
            return None, True
        resolved = self.http._resolve_proxy() if self.http else None
        if resolved and self.http._proxy_reachable(resolved[1], resolved[2]):
            ptype, host, port, _ = resolved
            scheme = {'SOCKS5': 'socks5h', 'SOCKS4': 'socks4a'}.get(ptype.name, 'http')
            return f"{scheme}://{host}:{port}", True
        return None, not px.get('fail_closed', True)

    def _analyze_websocket_response(self, response: str, payload: str) -> List[str]:
        """
        Analyse la réponse d'un WebSocket
        """
        issues = []

        # Réponse reflète le payload
        if payload in response:
            issues.append("Payload reflection")

            # Erreur SQL
            if 'sql' in response.lower() or 'mysql' in response.lower():
                issues.append("SQL error revealed")

                # Stack trace
                if 'stack' in response.lower() or 'trace' in response.lower():
                    issues.append("Stack trace revealed")

                    # Données sensibles
                    if 'password' in response.lower() or 'token' in response.lower():
                        issues.append("Sensitive data exposed")

                        # Injection réussie
                        if 'uid=' in response or 'root:' in response:
                            issues.append("Command execution detected")

                            return issues

    async def _attempt_websocket_injection(self, vuln: Vulnerability) -> bool:
        """
        Tente une injection avancée dans WebSocket
        """
        # Simulation
        return False

    def _extract_domain(self, url: str) -> str:
        """
        Extrait le domaine de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        if ':' in domain:
            domain = domain.split(':')[0]
            return domain

    def _get_websocket_solution(self) -> str:
        """
        Retourne la solution pour les WebSockets
        """
        return """
        Pour sécuriser les WebSockets:

        1. Authentification:
        - Valider les tokens dans la connexion WebSocket
        - Vérifier l'authentification avant d'accepter la connexion

        2. Validation des entrées:
        - Valider tous les messages reçus
        - Échapper les sorties
        - Vérifier le format des messages

        3. Autorisation:
        - Vérifier les droits pour chaque action
        - Limiter les actions disponibles

        4. Rate limiting:
        - Limiter le nombre de messages par seconde
        - Détecter les comportements anormaux

        5. Sécurité des messages:
        - Utiliser des tokens anti-CSRF dans les WebSockets
        - Valider l'origine des connexions
        - Chiffrer les messages sensibles
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - WebSockets",
        'steps': [
        f"1. Ouvrez les outils développeur (F12) → Network → WS",
        "2. Rechargez la page et observez les connexions WebSocket",
        "3. Envoyez des messages de test: <script>alert(1)</script>",
        "4. Observez les réponses",
        "5. Vérifiez si des données sensibles sont exposées"
        ],
        'tools': f"""
        # Outil en ligne
        https://www.websocket.org/echo.html

        # Extension Chrome
        WebSocket King Client

        # Test avec wscat (node)
        wscat -c ws://exemple.com/ws

        # Interception avec Burp Suite
        Proxy → WebSocket history
        """
        }
