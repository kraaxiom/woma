# modules/inpv/inpv_16.py
"""
WSTG-INPV-16: Testing for HTTP Incoming Requests
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INPV_16(BaseModule):
    """
    Module de test pour les requêtes HTTP entrantes
    Vérifie comment l'application traite les requêtes malformées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "HTTP Incoming Requests"
        self.wstg_id = "WSTG-INPV-16"
        self.description = "Test how the application handles malformed HTTP requests"

        # Méthodes HTTP à tester
        self.test_methods = [
        'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS',
        'TRACE', 'CONNECT', 'PATCH', 'PROPFIND', 'PROPPATCH',
        'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK',
        'INVALID', 'FOOBAR', '', 'GET/POST', 'GET%20'
        ]

        # Protocoles à tester
        self.test_protocols = [
        'HTTP/1.0', 'HTTP/1.1', 'HTTP/2.0', 'HTTP/0.9',
        'SPDY/3.1', 'INVALID', 'FOO/1.0', ''
        ]

        # En-têtes à tester
        self.test_headers = {
        'Content-Length': ['0', '-1', '100000000', 'invalid', ''],
        'Transfer-Encoding': ['chunked', 'identity', 'gzip', 'invalid', ''],
        'Host': ['', 'evil.com', f'{target}.evil.com', 'localhost', '127.0.0.1'],
        'User-Agent': ['', 'invalid', '\r\ninjected', '%0d%0ainjected'],
        'Referer': ['', 'javascript:alert(1)', 'data:text/html,<script>'],
        'X-Forwarded-For': ['', '127.0.0.1', 'invalid', '1.2.3.4.5']
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des requêtes malformées
        """
        self.logger.info(f" Scan HTTP Incoming Requests sur {self.target}")

        try:
            # 1. Tester différentes méthodes HTTP
            await self._test_http_methods()

            # 2. Tester différents protocoles
            await self._test_http_protocols()

            # 3. Tester des en-têtes malformés
            await self._test_malformed_headers()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Contournement de sécurité
        """
        self.logger.info(f" Exploitation HTTP Incoming Requests sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Tenter un contournement avec la méthode trouvée
            bypassed = await self._attempt_bypass(vuln)

            if bypassed:
                vuln.confirmed = True
                vuln.severity = Severity.HIGH
                vuln.cvss = 7.5
                vuln.bypassed = True
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _test_http_methods(self):
        """
        Teste différentes méthodes HTTP
        """
        for method in self.test_methods:
            try:
                # Construire une requête avec cette méthode
                response, status, headers = await self.http.request(method, self.target)

                # Analyser la réponse
                if status not in [200, 404, 405]: # Comportement inattendu
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name="Unexpected HTTP Method Handling",
                    description=f"Server accepts method '{method}' with unexpected status {status}",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    method=method,
                    status=status,
                    evidence=f"Method '{method}' returned {status}",
                    solution="Restrict allowed HTTP methods",
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/16-Testing_for_HTTP_Incoming_Requests"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _test_http_protocols(self):
        """
        Teste différents protocoles HTTP

        DÉSACTIVÉ : l'implémentation précédente envoyait toujours une requête
        GET normale (via self.http.request, qui négocie systématiquement en
        HTTP/1.1) SANS jamais réellement faire varier la ligne de requête —
        la variable `protocol` n'était jamais utilisée dans l'appel réseau.
        Résultat : un statut 200 garanti à chaque itération, donc 8 faux
        positifs "protocole accepté" à CHAQUE scan, y compris pour des
        chaînes délibérément invalides ('INVALID', 'FOO/1.0'). Tester
        réellement une ligne de requête HTTP forgée nécessite un socket brut
        (hors du client HTTP abstrait de WOMA) — non implémenté pour l'instant
        plutôt que de laisser tourner un générateur de faux positifs garantis.
        """
        self.logger.debug(
            "_test_http_protocols désactivé : nécessite un socket brut pour "
            "tester réellement des versions de protocole, non implémenté."
        )
        return

    async def _test_malformed_headers(self):
        """
        Teste des en-têtes malformés
        """
        for header_name, test_values in self.test_headers.items():
            for value in test_values:
                try:
                    # Construire des en-têtes malformés
                    custom_headers = {header_name: value}
                    response, status, headers = await self.http.get(
                    self.target,
                    headers=custom_headers
                    )

                    # Vérifier les réponses inhabituelles
                    if status >= 500:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                        name="Header Parsing Vulnerability",
                        description=f"Header '{header_name}' with value '{value}' caused error {status}",
                        severity=Severity.MEDIUM,
                        cvss=5.5,
                        url=self.target,
                        header=header_name,
                        header_value=value,
                        status=status,
                        evidence=f"Server error with malformed header",
                        solution="Robust header parsing and validation"
                        )
                        self.vulnerabilities.append(vuln)

                except Exception as e:
                    continue

    async def _attempt_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente un contournement en utilisant la vulnérabilité
        """
        # Pour les méthodes HTTP inattendues
        if hasattr(vuln, 'method') and vuln.method:
            # Tenter d'accéder à une ressource protégée avec cette méthode
            test_url = f"{self.target}/admin"
            try:
                response, status, headers = await self.http.request(vuln.method, test_url)
                if status == 200 and 'admin' in response.lower():
                    return True
            except:
                pass

            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle HTTP Incoming Requests",
        'steps': [
        "1. Utilisez curl pour tester différentes méthodes:",
        " curl -X INVALID http://target/",
        " curl -X PROPFIND http://target/",
        " curl -X TRACE http://target/",
        "2. Testez des en-têtes malformés:",
        " curl -H 'Content-Length: -1' http://target/",
        " curl -H 'Transfer-Encoding: invalid' http://target/",
        "3. Observez les réponses et les erreurs",
        "4. Cherchez des comportements inattendus"
        ],
        'test_examples': """
        # Méthodes HTTP
        curl -X INVALID http://target/
        curl -X PROPFIND http://target/
        curl -X TRACE http://target/
        curl -X GET/POST http://target/

        # En-têtes malformés
        curl -H 'Content-Length: -1' http://target/
        curl -H 'Transfer-Encoding: chunked, identity' http://target/
        curl -H 'Host: ' http://target/
        curl -H 'User-Agent: \r\nInjected' http://target/

        # Protocoles
        curl --http1.0 http://target/
        curl --http1.1 http://target/
        curl --http2 http://target/
        curl --http0.9 http://target/
        """,
        'risk': "Contournement de sécurité, injection d'en-têtes, déni de service",
        'impact': "Accès non autorisé, fuites d'informations, crash serveur"
        }

    def _get_solution(self) -> str:
        """
        Retourne la solution pour corriger la vulnérabilité
        """
        return """
        Pour sécuriser le traitement des requêtes HTTP:

        1. Validation stricte:
        - Liste blanche des méthodes HTTP autorisées
        - Rejeter les méthodes inconnues avec 405
        - Valider tous les en-têtes

        2. Parsing robuste:
        - Utiliser des parseurs HTTP standards
        - Gérer les erreurs sans fuites d'informations
        - Timeouts et limites de taille

        3. Headers:
        - Valider les longueurs
        - Rejeter les caractères de contrôle
        - Normaliser avant traitement

        4. Configuration serveur:
        - Désactiver les méthodes inutiles (TRACE, CONNECT)
        - Limiter la taille des en-têtes
        - Journaliser les requêtes suspectes

        5. WAF/Règles:
        - Bloquer les en-têtes malformés
        - Détecter les tentatives d'exploration
        """