# modules/conf/conf_08.py
"""
WSTG-CONF-08: Test RIA Cross Domain Policy
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import xml.etree.ElementTree as ET
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_08(BaseModule):
    """
    Module de test des politiques cross-domain (Flash, Silverlight)
    Vérifie crossdomain.xml et clientaccesspolicy.xml
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test RIA Cross Domain Policy"
        self.wstg_id = "WSTG-CONF-08"
        self.description = "Test Flash and Silverlight cross-domain policies"

        # Fichiers de politique
        self.policy_files = [
        {
        'name': 'crossdomain.xml',
        'path': '/crossdomain.xml',
        'type': 'flash',
        'description': 'Flash cross-domain policy'
        },
        {
        'name': 'clientaccesspolicy.xml',
        'path': '/clientaccesspolicy.xml',
        'type': 'silverlight',
        'description': 'Silverlight cross-domain policy'
        },
        {
        'name': 'custom-crossdomain.xml',
        'path': '/custom-crossdomain.xml',
        'type': 'flash',
        'description': 'Custom Flash policy'
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse des politiques cross-domain
        """
        self.logger.info(f" Scan Cross Domain Policy sur {self.target}")

        import asyncio
        try:
            await asyncio.gather(*[self._check_policy_file(p) for p in self.policy_files],
                                  return_exceptions=True)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test d'accès cross-domain
        """
        self.logger.info(f" Exploitation Cross Domain Policy sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'permissive_policy':
                # Tester si un domaine malveillant peut accéder
                accessible = await self._test_malicious_domain_access(vuln)

                if accessible:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _check_policy_file(self, policy: Dict):
        """
        Vérifie un fichier de politique spécifique
        """
        policy_url = urllib.parse.urljoin(self.target, policy['path'])

        import asyncio
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(policy_url), timeout=6)

            if await self.looks_found(policy_url, status, response):
                # Analyser le contenu
                analysis = self._analyze_policy_content(response, policy['type'])

                severity = Severity.HIGH if analysis['dangerous'] else Severity.INFO
                cvss = 7.0 if analysis['dangerous'] else 0.0

                vuln = Vulnerability(
                id=f"{self.wstg_id}-POL-{len(self.vulnerabilities)+1}",
                name=f"Cross-Domain Policy File Found",
                description=f"{policy['description']} found and analyzed",
                severity=severity,
                cvss=cvss,
                url=policy_url,
                category='permissive_policy' if analysis['dangerous'] else 'policy_file',
                policy_type=policy['type'],
                analysis=analysis,
                evidence=analysis['summary'],
                solution=self._get_policy_solution(analysis),
                references=[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/08-Test_RIA_Cross_Domain_Policy",
                "https://www.adobe.com/devnet/flashplayer/articles/cross_domain_policy.html"
                ]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur vérification {policy['path']}: {e}")

    def _analyze_policy_content(self, content: str, policy_type: str) -> Dict:
        """
        Analyse le contenu d'un fichier de politique
        """
        analysis = {
        'dangerous': False,
        'issues': [],
        'allowed_domains': [],
        'allow_http': False,
        'allow_headers': False,
        'summary': ''
        }

        if policy_type == 'flash':
            analysis = self._analyze_flash_policy(content)
        else:
            analysis = self._analyze_silverlight_policy(content)

        return analysis

    def _analyze_flash_policy(self, content: str) -> Dict:
        """
        Analyse un fichier crossdomain.xml
        """
        analysis = {
        'dangerous': False,
        'issues': [],
        'allowed_domains': [],
        'allow_http': False,
        'allow_headers': False,
        'summary': ''
        }

        try:
            # Parser le XML
            root = ET.fromstring(content)

            # Vérifier les domaines autorisés
            for domain_elem in root.findall('.//allow-access-from'):
                domain = domain_elem.get('domain', '')
                secure = domain_elem.get('secure', 'true')

                analysis['allowed_domains'].append({
                'domain': domain,
                'secure': secure
                })

                if domain == '*':
                    analysis['dangerous'] = True
                    analysis['issues'].append('Wildcard domain (*) allowed')
                    analysis['summary'] = 'CRITICAL: All domains allowed to access'

                if secure == 'false':
                    analysis['allow_http'] = True
                    analysis['issues'].append('Non-HTTPS connections allowed')
                    analysis['summary'] += ' HTTP allowed,'

            # Vérifier les en-têtes
            for header_elem in root.findall('.//allow-http-request-headers-from'):
                domain = header_elem.get('domain', '')
                headers = header_elem.get('headers', '')

                if domain == '*' and headers == '*':
                    analysis['dangerous'] = True
                    analysis['allow_headers'] = True
                    analysis['issues'].append('All headers allowed from any domain')
                    analysis['summary'] += ' All headers allowed,'

            if not analysis['issues']:
                analysis['summary'] = 'Policy appears safe'

        except Exception as e:
            analysis['issues'].append(f'XML parsing error: {str(e)}')
            analysis['summary'] = 'Malformed XML policy'

        return analysis

    def _analyze_silverlight_policy(self, content: str) -> Dict:
        """
        Analyse un fichier clientaccesspolicy.xml
        """
        analysis = {
        'dangerous': False,
        'issues': [],
        'allowed_domains': [],
        'allow_http': False,
        'allow_headers': False,
        'summary': ''
        }

        try:
            # Parser le XML
            root = ET.fromstring(content)

            # Chercher les domaines autorisés
            for resource in root.findall('.//domain'):
                uri = resource.get('uri', '')

                analysis['allowed_domains'].append(uri)

                if uri == '*':
                    analysis['dangerous'] = True
                    analysis['issues'].append('Wildcard domain (*) allowed')
                    analysis['summary'] = 'CRITICAL: All domains allowed'

                if uri.startswith('http:'):
                    analysis['allow_http'] = True
                    analysis['issues'].append('HTTP protocol allowed')
                    analysis['summary'] += ' HTTP allowed,'

            if not analysis['issues']:
                analysis['summary'] = 'Policy appears safe'

        except Exception as e:
            analysis['issues'].append(f'XML parsing error: {str(e)}')
            analysis['summary'] = 'Malformed XML policy'

        return analysis

    async def _test_malicious_domain_access(self, vuln: Vulnerability) -> bool:
        """
        Teste si un domaine malveillant peut accéder aux ressources
        """
        # Simuler une requête cross-origin
        test_headers = {
        'Origin': 'http://evil.com',
        'Access-Control-Request-Method': 'GET'
        }

        try:
            response, status, headers = await self.http.get(
            self.target,
            headers=test_headers
            )

            # Vérifier les en-têtes CORS
            if 'access-control-allow-origin' in headers:
                if headers['access-control-allow-origin'] == '*':
                    return True

        except Exception as e:
            pass

        return False

    def _get_policy_solution(self, analysis: Dict) -> str:
        """
        Retourne la solution basée sur l'analyse
        """
        if analysis['dangerous']:
            return """
            Configuration dangereuse détectée :

            1. Éviter l'utilisation de wildcard (*) dans les domaines autorisés
            2. Limiter l'accès aux domaines de confiance uniquement
            3. Forcer HTTPS avec secure="true"
            4. Restreindre les en-têtes autorisés
            5. Si non utilisé, supprimer le fichier de politique

            Exemple sécurisé pour crossdomain.xml:
            <?xml version="1.0"?>
            <cross-domain-policy>
            <allow-access-from domain="trusted-domain.com" secure="true"/>
            <allow-access-from domain="api.trusted-domain.com" secure="true"/>
            </cross-domain-policy>
            """
        else:
            return """
            Configuration acceptable mais vérifier :
            1. Les domaines listés sont-ils tous nécessaires ?
            2. La politique est-elle toujours requise ?
            3. Si non utilisée, supprimer le fichier
            """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez au fichier: {vuln.url}",
        "2. Analysez la configuration:",
        " - Présence de wildcard (*)",
        " - Domaines autorisés",
        " - secure flag (true/false)",
        " - En-têtes autorisés",
        "3. Vérifiez si ces domaines sont de confiance",
        "4. Testez avec un domaine malveillant"
        ],
        'tools': f"""
        # Télécharger la politique
        curl {vuln.url}

        # Vérification rapide
        curl {vuln.url} | grep -E 'domain="\\*"|allow-.*\\*'

        # Test avec origine malveillante
        curl -H "Origin: http://evil.com" -I {self.target}

        # Validation XML
        xmllint --format {vuln.url}
        """
        }