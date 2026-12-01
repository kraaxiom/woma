# modules/conf/conf_06.py
"""
WSTG-CONF-06: Test HTTP Methods
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_06(BaseModule):
    """
    Module de test des méthodes HTTP
    Vérifie les méthodes autorisées et leurs risques
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test HTTP Methods"
        self.wstg_id = "WSTG-CONF-06"
        self.description = "Test allowed HTTP methods and their security implications"

        # Méthodes HTTP à tester
        self.http_methods = [
        'GET',
        'POST',
        'HEAD',
        'OPTIONS',
        'PUT',
        'DELETE',
        'TRACE',
        'CONNECT',
        'PATCH',
        'PROPFIND',
        'PROPPATCH',
        'MKCOL',
        'COPY',
        'MOVE',
        'LOCK',
        'UNLOCK',
        'SEARCH',
        'REPORT',
        'MERGE',
        'BASELINE-CONTROL',
        'CHECKIN',
        'CHECKOUT',
        'LABEL',
        'UPDATE'
        ]

        # Méthodes dangereuses
        self.dangerous_methods = {
        'PUT': 'Can upload files to the server',
        'DELETE': 'Can delete files on the server',
        'TRACE': 'Can expose internal headers (XST attack)',
        'CONNECT': 'Can be used for tunneling',
        'PROPFIND': 'Can disclose file information (WebDAV)',
        'MKCOL': 'Can create directories (WebDAV)',
        'COPY': 'Can copy files (WebDAV)',
        'MOVE': 'Can move/rename files (WebDAV)',
        'LOCK': 'Can lock files (WebDAV)',
        'UNLOCK': 'Can unlock files (WebDAV)'
        }

        # Méthodes sécurisées
        self.safe_methods = ['GET', 'HEAD', 'OPTIONS']

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des méthodes HTTP
        """
        self.logger.info(f" Scan HTTP Methods sur {self.target}")

        try:
            # 1. Découvrir les méthodes via OPTIONS
            await self._test_options_method()

            # 2. Tester chaque méthode individuellement
            await self._test_all_methods()

            # 3. Tester les méthodes dangereuses
            await self._test_dangerous_methods()

            # 4. Vérifier le Cross-Site Tracing (XST)
            await self._test_xst()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Upload via PUT
        """
        self.logger.info(f" Exploitation HTTP Methods sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.method == 'PUT':
                # Tenter d'uploader un fichier
                uploaded = await self._test_put_upload(vuln)

                if uploaded:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_options_method(self):
        """
        Teste la méthode OPTIONS pour découvrir les méthodes autorisées
        """
        try:
            response, status, headers = await self.http.request('OPTIONS', self.target)

            if status == 200:
                # Extraire l'en-tête Allow
                if 'allow' in headers:
                    allowed_methods = headers['allow'].split(',')
                    allowed_methods = [m.strip().upper() for m in allowed_methods]

                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-OPT-{len(self.vulnerabilities)+1}",
                    name="HTTP Methods Discovery",
                    description=f"Server advertises {len(allowed_methods)} HTTP methods via OPTIONS",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=self.target,
                    category='methods_discovery',
                    allowed_methods=allowed_methods,
                    evidence=f"Allow: {', '.join(allowed_methods)}",
                    solution="Review and restrict unnecessary HTTP methods",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur OPTIONS: {e}")

    async def _test_all_methods(self):
        """
        Teste chaque méthode HTTP individuellement
        """
        for method in self.http_methods:
            try:
                response, status, headers = await self.http.request(method, self.target)

                # Analyser le code de statut
                if status == 200:
                    # Méthode acceptée
                    if method not in self.safe_methods:
                        severity = Severity.MEDIUM if method in self.dangerous_methods else Severity.LOW
                        cvss = 5.0 if method in self.dangerous_methods else 3.0

                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-METH-{len(self.vulnerabilities)+1}",
                        name=f"HTTP Method {method} Enabled",
                        description=f"HTTP method {method} is enabled on the server",
                        severity=severity,
                        cvss=cvss,
                        url=self.target,
                        category='http_method',
                        method=method,
                        status=status,
                        evidence=f"Method {method} returned status {status}",
                        solution=self._get_method_solution(method),
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

                elif status == 405:
                    pass

                elif status == 501:
                    pass

            except Exception:
                continue

    async def _test_dangerous_methods(self):
        """
        Teste spécifiquement les méthodes dangereuses
        """
        for method, description in self.dangerous_methods.items():
            try:
                response, status, headers = await self.http.request(method, self.target)

                # Un serveur qui bloque correctement la méthode répond
                # généralement 403/404/400 en plus de 405/501 — le check
                # d'origine (`!= 405 and != 501`) traitait TOUT le reste,
                # y compris un 403 "Forbidden" (méthode bien bloquée), comme
                # une preuve que la méthode est activée. Exiger un statut de
                # succès explicite (2xx) est la seule preuve honnête.
                if 200 <= status < 300:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-DANGER-{len(self.vulnerabilities)+1}",
                    name=f"Dangerous HTTP Method {method} Enabled",
                    description=f"Dangerous HTTP method {method} is enabled: {description}",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=self.target,
                    category='dangerous_method',
                    method=method,
                    status=status,
                    evidence=f"Method {method} returned status {status}",
                    solution=self._get_method_solution(method),
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception:
                continue

    async def _test_xst(self):
        """
        Teste la vulnérabilité Cross-Site Tracing (XST)
        """
        if 'TRACE' in [m.method for m in self.vulnerabilities if hasattr(m, 'method')]:
            try:
                response, status, headers = await self.http.request('TRACE', self.target)

                if status == 200:
                    response, status, headers = await self.http.request(
                    'TRACE',
                    self.target,
                    headers={'X-Test': 'vulnerable'}
                    )

                    if 'X-Test: vulnerable' in response:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-XST-{len(self.vulnerabilities)+1}",
                        name="Cross-Site Tracing (XST) Vulnerable",
                        description="TRACE method reflects headers, enabling XST attacks",
                        severity=Severity.MEDIUM,
                        cvss=5.0,
                        url=self.target,
                        category='xst',
                        evidence="TRACE method reflects custom headers",
                        solution="Disable TRACE method",
                        references=[
                        "https://owasp.org/www-community/attacks/Cross_Site_Tracing"
                        ]
                        )
                        self.vulnerabilities.append(vuln)

            except Exception:
                pass

    async def _test_put_upload(self, vuln: Vulnerability) -> bool:
        """
        Teste l'upload via PUT
        """
        test_file = "woma_test.txt"
        test_content = "WOMA Security Test"

        try:
            # Upload via PUT
            response, status, headers = await self.http.request(
            'PUT',
            f"{self.target}/{test_file}",
            data=test_content,
            headers={'Content-Type': 'text/plain'}
            )

            if status in [200, 201, 204]:
                # Vérifier si le fichier est accessible
                check_response, check_status, _ = await self.http.get(f"{self.target}/{test_file}")

                if check_status == 200 and test_content in check_response:
                    return True

        except Exception:
            pass

        return False

    def _get_method_solution(self, method: str) -> str:
        """
        Retourne la solution pour une méthode spécifique
        """
        solutions = {
        'PUT': "Désactiver PUT ou restreindre avec authentification et validation",
        'DELETE': "Désactiver DELETE ou nécessiter authentification forte",
        'TRACE': "Désactiver TRACE pour prévenir les attaques XST",
        'CONNECT': "Désactiver CONNECT sur les serveurs web standards",
        'PROPFIND': "Désactiver WebDAV si non utilisé",
        'MKCOL': "Désactiver WebDAV",
        'COPY': "Désactiver WebDAV",
        'MOVE': "Désactiver WebDAV",
        'LOCK': "Désactiver WebDAV",
        'UNLOCK': "Désactiver WebDAV"
        }

        return solutions.get(method, "Désactiver les méthodes HTTP non nécessaires")

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Testez les méthodes HTTP avec curl:",
        f" curl -X OPTIONS -v {self.target}",
        f" curl -X PUT -d 'test' {self.target}/test.txt",
        f" curl -X DELETE {self.target}/test.txt",
        f" curl -X TRACE -v {self.target}",
        "2. Vérifiez les codes de statut",
        "3. Pour PUT, essayez d'uploader un fichier",
        "4. Pour TRACE, vérifiez si les headers sont reflétés"
        ],
        'tools': f"""
# Découverte des méthodes
curl -X OPTIONS -v {self.target}

# Test PUT
curl -X PUT -d 'test' {self.target}/test.txt
curl {self.target}/test.txt

# Test DELETE
curl -X DELETE {self.target}/test.txt

# Test TRACE
curl -X TRACE -H "X-Test: vuln" -v {self.target}

# Test WebDAV
curl -X PROPFIND {self.target}/
curl -X MKCOL {self.target}/newdir
        """
        }
