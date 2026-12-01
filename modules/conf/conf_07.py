# modules/conf/conf_07.py
"""
WSTG-CONF-07: Test HTTP Strict Transport Security (HSTS)
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
from datetime import datetime, timedelta

from modules.base import BaseModule, Vulnerability, VulnerabilityType, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_07(BaseModule):
    """
    Module de test HSTS (HTTP Strict Transport Security)
    Vérifie la configuration et l'implémentation de HSTS
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test HTTP Strict Transport Security (HSTS)"
        self.wstg_id = "WSTG-CONF-07"
        self.description = "Test HSTS implementation and configuration"

        # Valeurs recommandées
        self.recommended_min_age = 31536000 # 1 an
        self.recommended_max_age = 63072000 # 2 ans

        # Sous-domaines à vérifier
        self.subdomains = [
        'www',
        'api',
        'admin',
        'mail',
        'webmail',
        'secure',
        'login',
        'auth',
        'cdn',
        'static',
        'assets'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la configuration HSTS
        """
        self.logger.info(f" Scan HSTS sur {self.target}")

        try:
            # 1. Vérifier la présence de HSTS (appelle _analyze_hsts_value en interne)
            await self._check_hsts_presence()

            # 2. Vérifier les sous-domaines
            await self._check_subdomains()

            # 4. Tester la précharge
            await self._test_hsts_preload()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test de downgrade attack
        """
        self.logger.info(f" Exploitation HSTS sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'hsts_missing':
                # Tenter un downgrade HTTP
                downgrade_possible = await self._test_downgrade_attack()

                if downgrade_possible:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _check_hsts_presence(self):
        """
        Vérifie la présence de l'en-tête HSTS
        """
        try:
            # Tester en HTTPS
            response, status, headers = await self.http.get(self.target)

            if 'strict-transport-security' in headers:
                hsts_value = headers['strict-transport-security']
                self._analyze_hsts_value(hsts_value)
            else:
                # HSTS manquant
                vuln = Vulnerability(
                id=f"{self.wstg_id}-MISS-{len(self.vulnerabilities)+1}",
                name="HSTS Header Missing",
                description="HTTP Strict Transport Security header is not set",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=self.target,
                category='hsts_missing',
                evidence="No Strict-Transport-Security header in HTTPS response",
                solution="Enable HSTS with appropriate max-age",
                references=[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security",
                "https://hstspreload.org/"
                ]
                )
                self.vulnerabilities.append(vuln)

                # Vérifier la redirection HTTP → HTTPS
                await self._check_http_redirect()

        except Exception as e:
            self.logger.debug(f"Erreur check HSTS: {e}")

    def _analyze_hsts_value(self, hsts_value: str):
        """
        Analyse la valeur de l'en-tête HSTS
        """
        max_age_match = re.search(r'max-age=(\d+)', hsts_value)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            if max_age < self.recommended_min_age:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-AGE-{len(self.vulnerabilities)+1}",
                    name="HSTS max-age Too Short",
                    description=f"HSTS max-age ({max_age}s) is less than recommended ({self.recommended_min_age}s)",
                    severity=Severity.LOW,
                    cvss=3.0,
                    url=self.target,
                    category='hsts_short_age',
                    evidence=f"max-age={max_age}",
                    solution="Increase HSTS max-age to at least 1 year (31536000s)",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

        if 'includesubdomains' not in hsts_value.lower():
            vuln = Vulnerability(
                id=f"{self.wstg_id}-SUB-{len(self.vulnerabilities)+1}",
                name="HSTS Missing includeSubDomains",
                description="HSTS header does not include 'includeSubDomains' directive",
                severity=Severity.LOW,
                cvss=2.0,
                url=self.target,
                category='hsts_no_subdomains',
                evidence=hsts_value,
                solution="Add 'includeSubDomains' to HSTS header",
                references=[]
            )
            self.vulnerabilities.append(vuln)

        if 'preload' not in hsts_value.lower():
            vuln = Vulnerability(
                id=f"{self.wstg_id}-PRELOAD-{len(self.vulnerabilities)+1}",
                name="HSTS Missing preload Directive",
                description="HSTS header does not include 'preload' directive",
                severity=Severity.INFO,
                cvss=0.0,
                url=self.target,
                category='hsts_no_preload',
                evidence=hsts_value,
                solution="Add 'preload' directive and submit to hstspreload.org",
                references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _check_http_redirect(self):
        """
        Vérifie la redirection HTTP → HTTPS
        """
        http_url = self.target.replace('https://', 'http://')

        try:
            response, status, headers = await self.http.get(http_url)

            if status in [301, 302, 307, 308]:
                location = headers.get('location', '')
                if 'https://' in location:
                    # Bonne redirection
                    pass
                else:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-REDIR-{len(self.vulnerabilities)+1}",
                    name="HTTP to HTTPS Redirect Missing",
                    description="HTTP redirects to non-HTTPS URL",
                    severity=Severity.MEDIUM,
                    cvss=4.0,
                    url=http_url,
                    category='http_redirect',
                    evidence=f"Redirects to: {location}",
                    solution="Ensure HTTP redirects to HTTPS",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
                # SYNTAX_FIXED: else:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
                    name="HTTP Site Accessible",
                    description="Site is accessible over unencrypted HTTP",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=http_url,
                    category='http_accessible',
                    evidence=f"HTTP endpoint returns status {status}",
                    solution="Redirect all HTTP traffic to HTTPS",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _check_subdomains(self):
        """
        Vérifie HSTS sur les sous-domaines (en parallèle avec timeout court)
        """
        import asyncio
        base_domain = self._extract_domain(self.target)
        if not base_domain:
            return

        async def check_one(sub):
            sub_url = f"https://{sub}.{base_domain}"
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(sub_url), timeout=5
                )
                if 'strict-transport-security' not in headers:
                    return Vulnerability(
                        id=f"{self.wstg_id}-SUB{sub}",
                        name="HSTS Missing on Subdomain",
                        description=f"Subdomain {sub}.{base_domain} lacks HSTS header",
                        severity=Severity.LOW,
                        cvss=2.0,
                        url=sub_url,
                        category='subdomain_hsts_missing',
                        evidence=f"Subdomain {sub} accessible without HSTS",
                        solution="Apply HSTS to all subdomains or use includeSubDomains",
                        references=[]
                    )
            except Exception:
                return None

        results = await asyncio.gather(*[check_one(s) for s in self.subdomains], return_exceptions=True)
        for r in results:
            if r and isinstance(r, VulnerabilityType):
                self.vulnerabilities.append(r)

    async def _test_hsts_preload(self):
        """
        Teste la compatibilité avec la preload list
        """
        import asyncio
        domain = self._extract_domain(self.target)
        if not domain:
            return

        preload_requirements = {
            'https': False, 'hsts': False, 'max_age_sufficient': False,
            'include_subdomains': False, 'preload_directive': False, 'http_redirect': False
        }

        # Vérifier HTTPS + HSTS en une seule requête
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(f"https://{domain}"), timeout=5
            )
            if status == 200:
                preload_requirements['https'] = True
            if 'strict-transport-security' in headers:
                preload_requirements['hsts'] = True
                hsts = headers['strict-transport-security'].lower()
                preload_requirements['preload_directive'] = 'preload' in hsts
                preload_requirements['include_subdomains'] = 'includesubdomains' in hsts
                age_match = re.search(r'max-age=(\d+)', hsts)
                if age_match and int(age_match.group(1)) >= self.recommended_min_age:
                    preload_requirements['max_age_sufficient'] = True
        except Exception:
            pass

        # Vérifier redirection HTTP → HTTPS
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(f"http://{domain}"), timeout=5
            )
            if status in [301, 302, 307, 308]:
                location = headers.get('location', '')
                if 'https://' in location:
                    preload_requirements['http_redirect'] = True
        except Exception:
            pass

        # Calculer le score
        score = sum(preload_requirements.values()) / len(preload_requirements)
        if score < 1.0:
            missing = [k for k, v in preload_requirements.items() if not v]
            vuln = Vulnerability(
                id=f"{self.wstg_id}-PRELOAD-{len(self.vulnerabilities)+1}",
                name="HSTS Preload Requirements Not Met",
                description=f"Site does not meet all HSTS preload requirements ({score:.0%})",
                severity=Severity.INFO,
                cvss=0.0,
                url=self.target,
                category='hsts_preload',
                evidence=f"Score: {score:.0%} - Missing: {', '.join(missing)}",
                solution="Meet all requirements at https://hstspreload.org",
                references=["https://hstspreload.org/"]
            )
            self.vulnerabilities.append(vuln)

    async def _test_downgrade_attack(self) -> bool:
        """
        Teste si un downgrade HTTP est possible
        """
        http_url = self.target.replace('https://', 'http://')

        try:
            response, status, headers = await self.http.get(http_url)

            # Si on obtient une réponse HTTP, le downgrade est possible
            return status == 200

        except:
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

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Vérifiez l'en-tête HSTS:",
        f" curl -I {self.target} | grep -i strict",
        "2. Testez la redirection HTTP:",
        f" curl -I {self.target.replace('https://', 'http://')}",
        "3. Vérifiez les sous-domaines:",
        f" curl -I https://www.{self._extract_domain(self.target)}",
        "4. Testez la précharge:",
        " https://hstspreload.org/?domain=" + self._extract_domain(self.target)
        ],
        'tools': f"""
# Vérification HSTS
curl -sI {self.target} | grep -i strict

# Test max-age
curl -sI {self.target} | grep -o 'max-age=[0-9]*'

# Test redirection
curl -I {self.target.replace('https://', 'http://')}

# Vérification sous-domaines
for sub in www api admin mail; do
        curl -I https://$sub.{self._extract_domain(self.target)} 2>/dev/null | grep -i strict
done

# Test preload
curl https://hstspreload.org/api/v2/preloadable?domain={self._extract_domain(self.target)}
        """
        }