# modules/conf/conf_10.py
"""
WSTG-CONF-10: Test for Subdomain Takeover
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
import dns.resolver
import socket
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_10(BaseModule):
    """
    Module de test pour les subdomain takeovers
    Détecte les sous-domaines vulnérables au détournement
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Subdomain Takeover"
        self.wstg_id = "WSTG-CONF-10"
        self.description = "Detect subdomains vulnerable to takeover"

        # Liste de sous-domaines courants
        self.common_subdomains = [
        'www', 'api', 'dev', 'staging', 'test', 'admin', 'mail',
        'webmail', 'blog', 'shop', 'store', 'app', 'm', 'mobile',
        'secure', 'login', 'auth', 'sso', 'id', 'accounts',
        'help', 'support', 'docs', 'documentation', 'wiki',
        'forum', 'community', 'chat', 'live', 'stream',
        'cdn', 'static', 'assets', 'media', 'images', 'img',
        'video', 'download', 'uploads', 'files', 'data',
        'db', 'database', 'mysql', 'redis', 'cache',
        'jenkins', 'gitlab', 'jira', 'confluence', 'bitbucket',
        'grafana', 'kibana', 'prometheus', 'metrics', 'stats',
        'monitor', 'monitoring', 'status', 'health',
        'backup', 'backups', 'archive', 'old', 'demo',
        'stage', 'preprod', 'pre-prod', 'qa', 'quality',
        'training', 'learn', 'education', 'academy',
        'partners', 'partner', 'clients', 'customer',
        'portal', 'dashboard', 'console', 'panel', 'control'
        ]

        # Services cloud vulnérables
        self.cloud_services = {
        'github': {
        'cname': ['.github.io', 'github.io'],
        'fingerprint': ["There isn't a GitHub Pages site here"],
        'service': 'GitHub Pages'
        },
        'heroku': {
        'cname': ['.herokuapp.com', 'herokuapp.com'],
        'fingerprint': ['No such app', 'Heroku | Application Error'],
        'service': 'Heroku'
        },
        'aws': {
        'cname': ['.cloudfront.net', '.s3.amazonaws.com', '.elb.amazonaws.com'],
        'fingerprint': ['NoSuchBucket', 'The specified bucket does not exist', '404 Not Found'],
        'service': 'AWS S3/CloudFront'
        },
        'azure': {
        'cname': ['.azurewebsites.net', '.cloudapp.net', '.trafficmanager.net'],
        'fingerprint': ['404 Not Found', 'The web site you are looking for is not available'],
        'service': 'Microsoft Azure'
        },
        'google': {
        'cname': ['.appspot.com', '.googleapis.com', '.storage.googleapis.com'],
        'fingerprint': ['404 Not Found', 'Error: Not Found', 'The requested URL / was not found'],
        'service': 'Google Cloud'
        },
        'shopify': {
        'cname': ['.myshopify.com'],
        'fingerprint': ['Sorry, this shop is currently unavailable'],
        'service': 'Shopify'
        },
        'wordpress': {
        'cname': ['.wordpress.com'],
        'fingerprint': ['Do you want to register'],
        'service': 'WordPress.com'
        },
        'tumblr': {
        'cname': ['.tumblr.com'],
        'fingerprint': ["There's nothing here"],
        'service': 'Tumblr'
        },
        'squarespace': {
        'cname': ['.squarespace.com'],
        'fingerprint': ['No such account', 'The site you are looking for could not be found'],
        'service': 'Squarespace'
        },
        'fastly': {
        'cname': ['.fastly.net'],
        'fingerprint': ['Fastly error: unknown domain'],
        'service': 'Fastly'
        },
        'netlify': {
        'cname': ['.netlify.com', '.netlify.app'],
        'fingerprint': ['Not Found - Request ID:', 'Page Not Found'],
        'service': 'Netlify'
        },
        'readme': {
        'cname': ['.readme.io'],
        'fingerprint': ["Project doesn't exist... yet!"],
        'service': 'ReadMe.io'
        },
        'surge': {
        'cname': ['.surge.sh'],
        'fingerprint': ['project not found'],
        'service': 'Surge.sh'
        },
        'unbounce': {
        'cname': ['.unbounce.com'],
        'fingerprint': ["The page you were looking for doesn't exist"],
        'service': 'Unbounce'
        },
        'bitbucket': {
        'cname': ['.bitbucket.io'],
        'fingerprint': ['Repository not found'],
        'service': 'Bitbucket'
        },
        'campaignmonitor': {
        'cname': ['.createsend.com'],
        'fingerprint': ['Trying to access your account'],
        'service': 'Campaign Monitor'
        },
        'desk': {
        'cname': ['.desk.com'],
        'fingerprint': ['Please try again or try Desk.com free for 14 days'],
        'service': 'Desk.com'
        },
        'freshdesk': {
        'cname': ['.freshdesk.com'],
        'fingerprint': ["The page you were looking for doesn't exist"],
        'service': 'Freshdesk'
        },
        'helpscout': {
        'cname': ['.helpscout.net'],
        'fingerprint': ['No settings were found'],
        'service': 'Help Scout'
        },
        'intercom': {
        'cname': ['.custom.intercom.help'],
        'fingerprint': ['This page is reserved for artistic expression'],
        'service': 'Intercom'
        },
        'statuspage': {
        'cname': ['.statuspage.io'],
        'fingerprint': ['Better Status Communication'],
        'service': 'StatusPage.io'
        },
        'uservoice': {
        'cname': ['.uservoice.com'],
        'fingerprint': ['This UserVoice subdomain is currently available'],
        'service': 'UserVoice'
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des sous-domaines vulnérables
        """
        self.logger.info(f" Scan Subdomain Takeover sur {self.target}")

        try:
            # 1. Extraire le domaine principal
            domain = self._extract_domain(self.target)
            self.logger.info(f" Domaine principal: {domain}")

            # 2. Énumérer les sous-domaines
            subdomains = await self._enumerate_subdomains(domain)
            self.logger.info(f" {len(subdomains)} sous-domaines trouvés")

            # 3. Vérifier chaque sous-domaine
            for subdomain in subdomains:
                await self._check_subdomain(subdomain, domain)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirmation du takeover
        """
        self.logger.info(f" Exploitation Subdomain Takeover sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'subdomain_takeover':
                # Vérifier si le sous-domaine est toujours vulnérable
                still_vulnerable = await self._verify_takeover(vuln)

                if still_vulnerable:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _enumerate_subdomains(self, domain: str) -> List[str]:
        """
        Énumère les sous-domaines (async, non-bloquant)
        """
        subdomains = []
        if not domain:
            return subdomains

        loop = asyncio.get_event_loop()

        async def resolve_sub(sub):
            subdomain_name = f"{sub}.{domain}"
            try:
                answers = await asyncio.wait_for(
                    loop.run_in_executor(None, dns.resolver.resolve, subdomain_name, 'A'),
                    timeout=2
                )
                if answers:
                    subdomains.append({
                        'name': subdomain_name,
                        'ip': str(answers[0]),
                        'type': 'dns'
                    })
            except Exception:
                pass

        await asyncio.gather(*[resolve_sub(s) for s in self.common_subdomains[:20]], return_exceptions=True)
        return subdomains

    async def _check_subdomain(self, subdomain: Dict, parent_domain: str):
        """
        Vérifie si un sous-domaine est vulnérable au takeover
        """
        sub_name = subdomain['name']
        sub_ip = subdomain['ip']

        try:
            # Vérifier les enregistrements CNAME
            cname = await self._get_cname(sub_name)

            if cname:
                # Le sous-domaine a un CNAME - vérifier s'il pointe vers un service cloud
                await self._check_cname_takeover(sub_name, cname, sub_ip)

                # Vérifier la réponse HTTP
                await self._check_http_response(sub_name)

        except Exception as e:
            self.logger.debug(f"Erreur vérification {sub_name}: {e}")

    async def _get_cname(self, domain: str) -> Optional[str]:
        """
        Récupère l'enregistrement CNAME (async)
        """
        loop = asyncio.get_event_loop()
        try:
            answers = await asyncio.wait_for(
                loop.run_in_executor(None, dns.resolver.resolve, domain, 'CNAME'),
                timeout=2
            )
            if answers:
                return str(answers[0]).rstrip('.')
        except Exception:
            pass
        return None

    async def _check_cname_takeover(self, subdomain: str, cname: str, ip: str):
        """
        Vérifie si un CNAME est vulnérable au takeover
        """
        cname_lower = cname.lower()

        for service_name, service_info in self.cloud_services.items():
            for cname_pattern in service_info['cname']:
                if cname_pattern in cname_lower:
                    # Vérifier si le service n'existe plus
                    vulnerable = await self._check_service_vulnerable(
                    subdomain, service_info
                    )

                    if vulnerable:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-CNAME-{len(self.vulnerabilities)+1}",
                        name="Subdomain Takeover Possible",
                        description=f"Subdomain {subdomain} points to unclaimed {service_info['service']} service",
                        severity=Severity.CRITICAL,
                        cvss=8.5,
                        url=f"http://{subdomain}",
                        category='subdomain_takeover',
                        subdomain=subdomain,
                        cname=cname,
                        service=service_info['service'],
                        evidence=f"CNAME: {cname}",
                        solution=self._get_takeover_solution(service_info['service']),
                        references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
                        f"https://github.com/EdOverflow/can-i-take-over-xyz/issues?q={service_info['service']}"
                        ]
                        )
                        self.vulnerabilities.append(vuln)
                        break

    async def _check_service_vulnerable(self, subdomain: str, service_info: Dict) -> bool:
        """
        Vérifie si un service cloud est inutilisé
        """
        try:
            response, status, headers = await self.http.get(f"http://{subdomain}")

            for fingerprint in service_info['fingerprint']:
                if fingerprint.lower() in response.lower():
                    return True

            return False

        except Exception:
            # Si la connexion échoue, le service pourrait être inactif
            return True

    async def _check_http_response(self, subdomain: str):
        """
        Vérifie la réponse HTTP du sous-domaine
        """
        try:
            response, status, headers = await self.http.get(f"http://{subdomain}")

            # Codes d'erreur courants pour les sous-domaines inactifs
            takeover_codes = [404, 403, 500, 502, 503, 504]

            if status in takeover_codes:
                # Vérifier si c'est une erreur générique
                error_patterns = [
                'not found', 'no such', 'doesn\'t exist', 'cannot be found',
                '404', 'forbidden', 'access denied', 'server error',
                'account suspended', 'hosting error', 'parked'
                ]

                for pattern in error_patterns:
                    if pattern in response.lower():
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-HTTP-{len(self.vulnerabilities)+1}",
                        name="Potential Subdomain Takeover",
                        description=f"Subdomain {subdomain} returns error {status}",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=f"http://{subdomain}",
                        category='potential_takeover',
                        subdomain=subdomain,
                        status=status,
                        evidence=f"HTTP {status} - {pattern}",
                        solution="Investigate and either remove DNS record or set up proper content",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        except Exception:
            # Sous-domaine sans réponse HTTP - pourrait être inactif
            vuln = Vulnerability(
            id=f"{self.wstg_id}-NOHTTP-{len(self.vulnerabilities)+1}",
            name="Inactive Subdomain",
            description=f"Subdomain {subdomain} has no HTTP response",
            severity=Severity.MEDIUM,
            cvss=5.0,
            url=f"http://{subdomain}",
            category='inactive_subdomain',
            subdomain=subdomain,
            evidence="No HTTP response",
            solution="Remove DNS record if not needed",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _verify_takeover(self, vuln: Vulnerability) -> bool:
        """
        Vérifie si le takeover est toujours possible
        """
        subdomain = vuln.subdomain

        try:
            response, status, headers = await self.http.get(f"http://{subdomain}")

            # Vérifier si toujours vulnérable
            if hasattr(vuln, 'service'):
                for fingerprint in self.cloud_services.get(vuln.service, {}).get('fingerprint', []):
                    if fingerprint.lower() in response.lower():
                        return True
                return status in [404, 403, 500, 502, 503, 504]

        except:
            return True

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

    def _get_takeover_solution(self, service: str) -> str:
        """
        Retourne la solution pour un service spécifique
        """
        return f"""
        Pour corriger le subdomain takeover sur {service}:

        1. Réclamer le service si toujours utilisé
        2. Supprimer l'enregistrement DNS CNAME
        3. Remplacer par un enregistrement A pointant vers votre serveur
        4. Vérifier que le contenu est correctement servi

        Actions immédiates:
        - Supprimer le CNAME pointant vers le service inactif
        - Ou créer le compte sur le service correspondant
        - Vérifier tous les sous-domaines régulièrement
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Vérifiez le CNAME: dig {vuln.subdomain} CNAME",
        f"2. Testez l'accès HTTP: curl -I {vuln.subdomain}",
        "3. Essayez de créer un compte sur le service correspondant",
        "4. Vérifiez si vous pouvez prendre possession du sous-domaine",
        "5. Documentez la preuve de concept"
        ],
        'tools': f"""
        # Vérification DNS
        dig {vuln.subdomain} CNAME
        nslookup {vuln.subdomain}

        # Test HTTP
        curl -I {vuln.subdomain}
        curl {vuln.subdomain}

        # Vérification WHOIS
        whois {vuln.subdomain}

        # Scan de sous-domaines
        sublist3r -d {self._extract_domain(self.target)}
        amass enum -d {self._extract_domain(self.target)}
        """
        }
