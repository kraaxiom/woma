# modules/inpv/inpv_17.py
"""
WSTG-INPV-17: Testing for Host Header Injection
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INPV_17(BaseModule):
    """
    Module de test pour les injections d'en-tête Host
    Détecte les vulnérabilités de cache poisoning et password reset
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Host Header Injection"
        self.wstg_id = "WSTG-INPV-17"
        self.description = "Test for Host header injection vulnerabilities"

        # Payloads
        self.payloads = load_payloads('host_header.txt')

        # Hôtes de test
        self.test_hosts = [
        'evil.com',
        'localhost',
        '127.0.0.1',
        f'{target}.evil.com',
        'not-target.com',
        '192.168.1.1',
        '10.0.0.1'
        ]

        # Endpoints sensibles
        self.sensitive_endpoints = [
        '/reset-password',
        '/forgot-password',
        '/login',
        '/auth',
        '/api',
        '/admin'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des injections Host header
        """
        self.logger.info(f" Scan Host Header Injection sur {self.target}")

        try:
            # 1. Tester différents hôtes
            await self._test_host_headers()

            # 2. Tester avec des hôtes malformés
            await self._test_malformed_hosts()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Cache poisoning et password reset
        """
        self.logger.info(f" Exploitation Host Header Injection sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Tenter un cache poisoning
            poisoned = await self._attempt_cache_poisoning(vuln)

            # Tenter un password reset hijacking
            hijacked = await self._attempt_password_reset_hijack(vuln)

            if poisoned or hijacked:
                vuln.confirmed = True
                vuln.severity = Severity.HIGH
                vuln.cvss = 8.0
                vuln.cache_poisoned = poisoned
                vuln.password_reset_hijack = hijacked
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _test_host_headers(self):
        """
        Teste différents en-têtes Host
        """
        for test_host in self.test_hosts:
            try:
                headers = {'Host': test_host}
                response, status, headers_resp = await self.http.get(
                self.target,
                headers=headers
                )

                # Vérifier si l'hôte est reflété
                if test_host in response or test_host in str(headers_resp):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name="Host Header Injection",
                    description=f"Host header '{test_host}' is reflected in response",
                    severity=Severity.MEDIUM,
                    cvss=6.0,
                    url=self.target,
                    injected_host=test_host,
                    evidence=f"Host '{test_host}' found in response",
                    solution=self._get_solution(),
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection",
                    "https://portswigger.net/web-security/host-header"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _test_malformed_hosts(self):
        """
        Teste des en-têtes Host malformés
        """
        malformed_hosts = [
        '',
        ' ',
        'localhost:80',
        '127.0.0.1:80',
        'evil.com:80',
        'localhost:443',
        '127.0.0.1:443',
        'evil.com:443',
        'localhost:8080',
        '127.0.0.1:8080',
        'evil.com:8080',
        'localhost:invalid',
        '127.0.0.1:invalid',
        'evil.com:invalid'
        ]

        for test_host in malformed_hosts:
            try:
                headers = {'Host': test_host}
                response, status, headers_resp = await self.http.get(
                self.target,
                headers=headers
                )

                # Vérifier les comportements inhabituels
                if status >= 500:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name="Malformed Host Header Handling",
                    description=f"Malformed Host header '{test_host}' caused error {status}",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=self.target,
                    injected_host=test_host,
                    status=status,
                    evidence=f"Error {status} with malformed Host",
                    solution="Robust Host header validation"
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_cache_poisoning(self, vuln: Vulnerability) -> bool:
        """
        Tente un empoisonnement de cache via Host header
        """
        # Première requête pour empoisonner
        poison_host = 'evil.com'
        headers = {'Host': poison_host}

        try:
            response1, status1, headers1 = await self.http.get(
            self.target,
            headers=headers
            )

            # Deuxième requête avec l'hôte normal
            response2, status2, headers2 = await self.http.get(self.target)

            # Vérifier si la réponse empoisonnée est revenue
            if poison_host in response2 or poison_host in str(headers2):
                return True

        except Exception as e:
            pass

        return False

    async def _attempt_password_reset_hijack(self, vuln: Vulnerability) -> bool:
        """
        Tente un détournement de reset de mot de passe
        """
        # Chercher un endpoint de reset
        for endpoint in self.sensitive_endpoints:
            test_url = urllib.parse.urljoin(self.target, endpoint)

            try:
                headers = {'Host': 'evil.com'}
                response, status, headers_resp = await self.http.get(
                test_url,
                headers=headers
                )

                # Vérifier si l'hôte apparaît dans les liens de reset
                if 'evil.com' in response:
                    return True

            except Exception as e:
                continue

            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle Host Header Injection",
        'steps': [
        "1. Utilisez curl pour modifier l'en-tête Host:",
        " curl -H 'Host: evil.com' https://target/",
        "2. Observez si 'evil.com' apparaît dans la réponse",
        "3. Testez des variations: localhost, 127.0.0.1, target.evil.com",
        "4. Vérifiez les endpoints sensibles:",
        " curl -H 'Host: evil.com' https://target/reset-password",
        "5. Si les liens de reset pointent vers evil.com, vulnérabilité critique"
        ],
        'payloads': """
        # Hôtes de test
        evil.com
        localhost
        127.0.0.1
        target.evil.com
        not-target.com

        # Ports
        localhost:80
        localhost:443
        evil.com:8080

        # Malformés
        :80
        :443
        :evil.com
        localhost:invalid

        # Avec double Host
        Host: evil.com
        Host: target.com
        """,
        'risk': "Cache poisoning, détournement de reset password, contournement de sécurité",
        'impact': "Redirection vers sites malveillants, prise de contrôle de comptes"
        }

    def _get_solution(self) -> str:
        """
        Retourne la solution pour corriger la vulnérabilité
        """
        return """
        Pour corriger les injections Host header:

        1. Validation stricte:
        - Liste blanche des hôtes autorisés
        - Valider que l'hôte correspond au serveur
        - Rejeter les hôtes inattendus

        2. Génération d'URLs:
        - Utiliser des URLs absolues avec protocole
        - Ne pas utiliser l'en-tête Host pour générer des liens
        - Utiliser SERVER_NAME configuré

        3. Password reset:
        - Envoyer les liens de reset avec l'URL configurée
        - Valider le token sans utiliser l'hôte

        4. Cache:
        - Configurer le cache pour inclure l'en-tête Host dans la clé
        - Vary: Host

        5. WAF/Règles:
        - Bloquer les hôtes non autorisés
        - Détecter les injections dans Host
        """