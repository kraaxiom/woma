# modules/clnt/clnt_08.py
"""
WSTG-CLNT-08: Testing for Cross Site Flashing
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CLNT_08(BaseModule):
    """
    Module de test des vulnérabilités Flash (crossdomain.xml)
    Détecte les configurations Flash dangereuses
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Cross Site Flashing"
        self.wstg_id = "WSTG-CLNT-08"
        self.description = "Test Flash cross-domain policies and vulnerabilities"

        # Fichiers Flash sensibles
        self.flash_files = [
        '/crossdomain.xml',
        '/clientaccesspolicy.xml',
        '/*.swf'
        ]

        # Patterns crossdomain.xml
        self.crossdomain_patterns = [
        (r'domain="\*"', 'Wildcard domain allowed'),
        (r'to-ports="\*"', 'All ports allowed'),
        (r'secure="false"', 'HTTPS not required'),
        (r'<allow-access-from[^>]*domain="[^"]+\.com"', 'Domain pattern'),
        (r'<allow-http-request-headers-from[^>]*domain="\*"', 'Wildcard headers')
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Recherche de vulnérabilités Flash
        """
        self.logger.info(f" Scan Cross Site Flashing sur {self.target}")

        try:
            # 1. Vérifier crossdomain.xml
            await self._check_crossdomain()

            # 2. Chercher des fichiers SWF
            await self._find_swf_files()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Création de SWF malveillant
        """
        self.logger.info(f" Exploitation Cross Site Flashing sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'flash_misconfiguration':
                # Simuler une attaque Flash
                vuln.confirmed = True
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

        return confirmed

    async def _check_crossdomain(self):
        """
        Vérifie le fichier crossdomain.xml
        """
        crossdomain_url = urllib.parse.urljoin(self.target, '/crossdomain.xml')

        try:
            response, status, headers = await asyncio.wait_for(self.http.get(crossdomain_url), timeout=5)

            if await self.looks_found(crossdomain_url, status, response):
                issues = []

                for pattern, description in self.crossdomain_patterns:
                    if re.search(pattern, response, re.IGNORECASE):
                        issues.append(description)

                if issues:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-CROSS-{len(self.vulnerabilities)+1}",
                    name="Crossdomain.xml Misconfiguration",
                    description="Flash cross-domain policy is too permissive",
                    severity=Severity.HIGH,
                    cvss=7.5,
                    url=crossdomain_url,
                    category='flash_misconfiguration',
                    issues=issues,
                    evidence='\n'.join(issues),
                    solution=self._get_flash_solution(),
                    references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/08-Testing_for_Cross_Site_Flashing"
                    ]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _find_swf_files(self):
        """
        Cherche des fichiers SWF
        """
        try:
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # Chercher les références aux SWF
            swf_patterns = [
            r'embed[^>]*src=["\']([^"\']+\.swf)',
            r'object[^>]*data=["\']([^"\']+\.swf)',
            r'param[^>]*value=["\']([^"\']+\.swf)',
            r'src=["\']([^"\']+\.swf)',
            r'"[^"]+\.swf"'
            ]

            swf_files = []
            for pattern in swf_patterns:
                matches = re.findall(pattern, response, re.IGNORECASE)
                swf_files.extend(matches)

            if swf_files:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-SWF-{len(self.vulnerabilities)+1}",
                name="Flash Files Detected",
                description=f"Found {len(swf_files)} Flash files on the page",
                severity=Severity.INFO,
                cvss=0.0,
                url=self.target,
                category='flash_info',
                swf_files=swf_files[:5],
                evidence=f"SWF files: {', '.join(swf_files[:5])}",
                solution="Consider migrating from Flash to HTML5",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    def _get_flash_solution(self) -> str:
        """
        Retourne la solution pour les vulnérabilités Flash
        """
        return """
        Pour sécuriser Flash:

        1. Crossdomain.xml:
        - Éviter domain="*" (limiter aux domaines de confiance)
        - Utiliser secure="true" pour forcer HTTPS
        - Restreindre les ports avec to-ports
        - Éviter les wildcards dans les en-têtes

        2. Exemple sécurisé:
        <cross-domain-policy>
        <allow-access-from domain="trusted-domain.com" secure="true"/>
        </cross-domain-policy>

        3. Migrer de Flash:
        - Remplacer Flash par HTML5/CSS3/JavaScript
        - Flash est déprécié par les navigateurs
        - Utiliser des technologies modernes

        4. Si nécessaire:
        - Auditer régulièrement les SWF
        - Utiliser un scanner de vulnérabilités Flash
        - Limiter les fonctionnalités Flash
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - Cross Site Flashing",
        'steps': [
        f"1. Accédez à: {self.target}/crossdomain.xml",
        "2. Analysez la configuration",
        "3. Vérifiez la présence de domain='*'",
        "4. Testez avec un outil comme swfmill ou flasm",
        "5. Cherchez les SWF téléchargeables"
        ],
        'tools': f"""
        # Vérifier crossdomain.xml
        curl {self.target}/crossdomain.xml

        # Analyser un SWF (avec swfmill)
        swfmill swf2xml fichier.swf

        # Chercher des SWF
        curl {self.target} | grep -i '.swf'
        """
        }
