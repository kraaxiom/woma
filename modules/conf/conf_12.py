# modules/conf/conf_12.py
"""
WSTG-CONF-12: Test Content Security Policy (CSP)
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_12(BaseModule):
    """
    Module de test Content Security Policy (CSP)
    Analyse et évalue la configuration CSP
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Content Security Policy (CSP)"
        self.wstg_id = "WSTG-CONF-12"
        self.description = "Test and analyze Content Security Policy configuration"

        # Directives CSP
        self.csp_directives = [
        'default-src',
        'script-src',
        'style-src',
        'img-src',
        'connect-src',
        'font-src',
        'object-src',
        'media-src',
        'frame-src',
        'sandbox',
        'report-uri',
        'report-to',
        'upgrade-insecure-requests',
        'block-all-mixed-content',
        'require-sri-for',
        'worker-src',
        'manifest-src',
        'prefetch-src',
        'navigate-to',
        'base-uri',
        'form-action',
        'frame-ancestors',
        'plugin-types'
        ]

        # Sources dangereuses
        self.dangerous_sources = [
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'unsafe-hashes'",
        "data:",
        "blob:",
        "filesystem:",
        "*",
        "http:",
        "https:"
        ]

        # Recommandations de base
        self.base_recommendations = {
        'default-src': "'self'",
        'script-src': "'self'",
        'style-src': "'self'",
        'img-src': "'self' data:",
        'connect-src': "'self'",
        'font-src': "'self'",
        'object-src': "'none'",
        'media-src': "'self'",
        'frame-src': "'none'",
        'form-action': "'self'",
        'frame-ancestors': "'none'",
        'base-uri': "'self'"
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse de la CSP
        """
        self.logger.info(f" Scan Content Security Policy sur {self.target}")

        try:
            # 1. Récupérer la CSP
            csp_data = await self._get_csp()

            if csp_data:
                # 2. Analyser la configuration
                await self._analyze_csp(csp_data)

                # 3. Vérifier le report-uri
                await self._check_report_uri()

                # 4. Tester les contournements
                await self._test_bypasses()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test d'évasion CSP
        """
        self.logger.info(f" Exploitation CSP sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'csp_bypass':
                # Tester un vrai bypass
                bypassed = await self._test_actual_bypass(vuln)

                if bypassed:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _get_csp(self) -> Optional[Dict]:
        """
        Récupère la CSP depuis les en-têtes
        """
        csp_data = {
        'headers': {},
        'meta': None,
        'directives': {}
        }

        try:
            response, status, headers = await self.http.get(self.target)

            # Vérifier les en-têtes CSP
            csp_headers = ['content-security-policy', 'content-security-policy-report-only']

            for header in csp_headers:
                if header in headers:
                    csp_data['headers'][header] = headers[header]
                    self._parse_csp(headers[header], csp_data['directives'])

            # Vérifier les balises meta
            meta_csp = re.search(r'<meta[^>]*http-equiv=["\']content-security-policy["\'][^>]*content=["\']([^"\']+)["\']', response, re.IGNORECASE)
            if meta_csp:
                csp_data['meta'] = meta_csp.group(1)
                self._parse_csp(meta_csp.group(1), csp_data['directives'])

            if csp_data['headers'] or csp_data['meta']:
                return csp_data

        except Exception as e:
            self.logger.debug(f"Erreur récupération CSP: {e}")

        return None

    def _parse_csp(self, csp_string: str, directives: Dict):
        """
        Parse une chaîne CSP en directives
        """
        parts = csp_string.split(';')
        for part in parts:
            part = part.strip()
            if part:
                tokens = part.split()
                if tokens:
                    directive = tokens[0]
                    values = tokens[1:] if len(tokens) > 1 else []
                    directives[directive] = values

    async def _analyze_csp(self, csp_data: Dict):
        """
        Analyse la configuration CSP
        """
        directives = csp_data['directives']

        # 1. Vérifier si la CSP est présente
        if not directives:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-MISSING-{len(self.vulnerabilities)+1}",
            name="Content Security Policy Missing",
            description="No Content Security Policy header found",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=self.target,
            category='csp_missing',
            evidence="No CSP headers or meta tags",
            solution="Implement a strong Content Security Policy",
            references=[
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/12-Test_Content_Security_Policy",
            "https://csp-evaluator.withgoogle.com/"
            ]
            )
            self.vulnerabilities.append(vuln)
            return

        # 2. Vérifier les directives manquantes
        missing_directives = []
        for directive in ['default-src', 'script-src', 'object-src', 'base-uri']:
            if directive not in directives:
                missing_directives.append(directive)

        if missing_directives:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-MISSING-DIR-{len(self.vulnerabilities)+1}",
            name="CSP Missing Critical Directives",
            description=f"CSP missing directives: {', '.join(missing_directives)}",
            severity=Severity.MEDIUM,
            cvss=4.0,
            url=self.target,
            category='csp_missing_directives',
            evidence=f"Missing: {', '.join(missing_directives)}",
            solution="Add missing CSP directives",
            references=[]
            )
            self.vulnerabilities.append(vuln)

        # 3. Vérifier les sources dangereuses
        for directive, sources in directives.items():
            dangerous = []
            for source in sources:
                if source in self.dangerous_sources:
                    dangerous.append(source)

            if dangerous:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-DANGER-{len(self.vulnerabilities)+1}",
                name=f"Dangerous CSP Source in {directive}",
                description=f"Directive {directive} contains dangerous sources: {', '.join(dangerous)}",
                severity=Severity.HIGH if "'unsafe-inline'" in dangerous or "'unsafe-eval'" in dangerous else Severity.MEDIUM,
                cvss=7.0 if "'unsafe-inline'" in dangerous or "'unsafe-eval'" in dangerous else 5.0,
                url=self.target,
                category='csp_dangerous_source',
                directive=directive,
                dangerous_sources=dangerous,
                evidence=f"{directive}: {', '.join(sources)}",
                solution=self._get_dangerous_source_solution(directive, dangerous),
                references=[]
                )
                self.vulnerabilities.append(vuln)

        # 4. Vérifier les wildcards
        for directive, sources in directives.items():
            if '*' in sources:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-WILDCARD-{len(self.vulnerabilities)+1}",
                name=f"Wildcard in CSP {directive}",
                description=f"Directive {directive} uses wildcard (*) allowing all sources",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=self.target,
                category='csp_wildcard',
                directive=directive,
                evidence=f"{directive}: {', '.join(sources)}",
                solution=f"Replace wildcard with specific domains in {directive}",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        # 5. Vérifier script-src unsafe-inline sans nonce
        if 'script-src' in directives:
            script_src = directives['script-src']
            if "'unsafe-inline'" in script_src:
                has_nonce = any(s.startswith("'nonce-") for s in script_src)
                if not has_nonce:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-UNSAFE-INLINE-{len(self.vulnerabilities)+1}",
                    name="Unsafe Inline Scripts Allowed",
                    description="script-src allows unsafe-inline without nonce",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=self.target,
                    category='csp_unsafe_inline',
                    evidence="'unsafe-inline' present without nonce",
                    solution="Use nonce or hash for inline scripts, or remove unsafe-inline",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        # 6. Vérifier la présence de base-uri
        if 'base-uri' not in directives:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-BASE-URI-{len(self.vulnerabilities)+1}",
            name="base-uri Directive Missing",
            description="CSP missing base-uri directive - vulnerable to base tag hijacking",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=self.target,
            category='csp_missing_base_uri',
            evidence="base-uri not defined",
            solution="Add 'base-uri' directive to restrict base URLs",
            references=[]
            )
            self.vulnerabilities.append(vuln)

        # 7. Vérifier object-src
        if 'object-src' not in directives or directives['object-src'] == ["'none'"]:
            pass
        else:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-OBJECT-SRC-{len(self.vulnerabilities)+1}",
            name="object-src Not Restricted",
            description="object-src should be set to 'none' to prevent plugin content",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=self.target,
            category='csp_object_src',
            evidence=f"object-src: {directives.get('object-src', 'missing')}",
            solution="Set object-src to 'none'",
            references=[]
            )
            self.vulnerabilities.append(vuln)

        # 8. Vérifier upgrade-insecure-requests
        if 'upgrade-insecure-requests' not in directives:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-UPGRADE-{len(self.vulnerabilities)+1}",
            name="upgrade-insecure-requests Missing",
            description="CSP missing upgrade-insecure-requests directive",
            severity=Severity.LOW,
            cvss=2.0,
            url=self.target,
            category='csp_missing_upgrade',
            evidence="upgrade-insecure-requests not present",
            solution="Add 'upgrade-insecure-requests' to force HTTPS",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _check_report_uri(self):
        """
        Vérifie la présence de report-uri
        """
        try:
            response, status, headers = await self.http.get(self.target)

            csp = headers.get('content-security-policy', '')
            if 'report-uri' not in csp and 'report-to' not in csp:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-REPORT-{len(self.vulnerabilities)+1}",
                name="CSP Reporting Not Configured",
                description="CSP does not include report-uri or report-to for violation reporting",
                severity=Severity.LOW,
                cvss=1.0,
                url=self.target,
                category='csp_no_reporting',
                evidence="No reporting directives",
                solution="Add report-uri or report-to directive to monitor CSP violations",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception:
            pass

    async def _test_bypasses(self):
        """
        Teste les contournements CSP courants
        """
        bypass_techniques = [
        {
        'name': 'JSONP Bypass',
        'payload': '<script src="https://www.google.com/complete/search?client=chrome&q=test&jsonp=alert(1)//"></script>',
        'condition': "'unsafe-eval' in script-src"
        },
        {
        'name': 'AngularJS Bypass',
        'payload': '{{constructor.constructor("alert(1)")()}}',
        'condition': "'unsafe-eval' in script-src and angular in use"
        },
        {
        'name': 'Base Tag Bypass',
        'payload': '<base href="https://evil.com/">',
        'condition': "base-uri missing or permissive"
        }
        ]

        # Ces tests nécessitent une analyse plus poussée
        # Pour l'instant, on note les conditions potentielles

    async def _test_actual_bypass(self, vuln: Vulnerability) -> bool:
        """
        Teste un vrai contournement CSP
        """
        # Implémentation complexe - nécessite un navigateur headless
        # Pour l'instant, retourner False
        return False

    def _get_dangerous_source_solution(self, directive: str, sources: List[str]) -> str:
        """
        Retourne la solution pour les sources dangereuses
        """
        solutions = []
        if "'unsafe-inline'" in sources:
            solutions.append("Remplacer unsafe-inline par des nonces ou des hashs")
        if "'unsafe-eval'" in sources:
            solutions.append("Éviter eval() et utiliser des fonctions sécurisées")
        if "data:" in sources:
            solutions.append("Restreindre data: aux images seulement")
        if "*" in sources:
            solutions.append("Remplacer * par des domaines spécifiques")

        return "Pour " + directive + ":\n- " + "\n- ".join(solutions)

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Vérifiez la CSP: curl -I {self.target} | grep -i csp",
        "2. Utilisez l'évaluateur CSP de Google:",
        " https://csp-evaluator.withgoogle.com/",
        "3. Testez avec des injections XSS",
        "4. Vérifiez les rapports CSP si configurés"
        ],
        'tools': f"""
# Vérification CSP
curl -sI {self.target} | grep -i content-security-policy

# Analyse CSP en ligne
curl https://csp-evaluator.withgoogle.com/ -d "csp=$(curl -sI {self.target} | grep -i content-security-policy | cut -d' ' -f2-)"

# Test avec navigateur
# Ouvrez la console développeur → onglet Sécurité

# Générateur CSP
https://report-uri.com/home/generate
        """
        }
