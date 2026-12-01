# modules/info/info_03.py
"""
WSTG-INFO-03: Review Webserver Metafiles for Information Leakage
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

from typing import List, Dict, Optional
import urllib.parse
import re

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_03(BaseModule):
    """
    Module d'analyse des fichiers meta du serveur
    Vérifie robots.txt, sitemap.xml, crossdomain.xml, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Review Webserver Metafiles"
        self.wstg_id = "WSTG-INFO-03"
        self.description = "Review webserver metafiles for information leakage"

        self.metafiles = [
            {
                'name': 'robots.txt',
                'path': '/robots.txt',
                'description': 'Robots exclusion file'
            },
            {
                'name': 'sitemap.xml',
                'path': '/sitemap.xml',
                'description': 'Sitemap file'
            },
            {
                'name': 'sitemap_index.xml',
                'path': '/sitemap_index.xml',
                'description': 'Sitemap index'
            },
            {
                'name': 'crossdomain.xml',
                'path': '/crossdomain.xml',
                'description': 'Flash cross-domain policy'
            },
            {
                'name': 'clientaccesspolicy.xml',
                'path': '/clientaccesspolicy.xml',
                'description': 'Silverlight cross-domain policy'
            },
            {
                'name': 'security.txt',
                'path': '/.well-known/security.txt',
                'description': 'Security contact information'
            },
            {
                'name': 'humans.txt',
                'path': '/humans.txt',
                'description': 'Credits file'
            },
            {
                'name': 'ads.txt',
                'path': '/ads.txt',
                'description': 'Authorized Digital Sellers'
            },
            {
                'name': 'keybase.txt',
                'path': '/.well-known/keybase.txt',
                'description': 'Keybase verification'
            },
            {
                'name': 'openid-configuration',
                'path': '/.well-known/openid-configuration',
                'description': 'OpenID Connect discovery'
            },
            {
                'name': 'apple-app-site-association',
                'path': '/.well-known/apple-app-site-association',
                'description': 'Apple app association'
            },
            {
                'name': 'assetlinks.json',
                'path': '/.well-known/assetlinks.json',
                'description': 'Android app links'
            }
        ]

        self.sensitive_robots_patterns = [
            r'Disallow:\s*/admin',
            r'Disallow:\s*/backup',
            r'Disallow:\s*/config',
            r'Disallow:\s*/private',
            r'Disallow:\s*/internal',
            r'Disallow:\s*/secure',
            r'Disallow:\s*/hidden',
            r'Disallow:\s*/tmp',
            r'Disallow:\s*/temp',
            r'Disallow:\s*/logs?',
            r'Disallow:\s*/cache',
            r'Disallow:\s*/uploads?',
            r'Disallow:\s*/downloads?',
            r'Disallow:\s*/includes?',
            r'Disallow:\s*/modules?',
            r'Disallow:\s*/components?',
            r'Disallow:\s*/plugins?',
            r'Disallow:\s*/themes?',
            r'Disallow:\s*/vendor',
            r'Disallow:\s*/node_modules'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Vérification des fichiers meta
        """
        self.logger.info(f" Scan Metafiles sur {self.target}")

        try:
            for metafile in self.metafiles:
                await self._check_metafile(metafile)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Validation des chemins trouvés
        """
        self.logger.info(f" Exploitation Metafiles sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'robots_paths':
                accessed = await self._check_path_access(vuln)

                if accessed:
                    vuln.confirmed = True
                    vuln.severity = Severity.MEDIUM
                    vuln.cvss = 5.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _check_metafile(self, metafile: Dict):
        """
        Vérifie un fichier meta spécifique
        """
        file_url = urllib.parse.urljoin(self.target, metafile['path'])

        try:
            response, status, headers = await self.http.get(file_url)

            if await self.looks_found(file_url, status, response):
                analysis = await self._analyze_metafile_content(
                    metafile['name'],
                    response,
                    file_url
                )

                if analysis['sensitive']:
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                        name=f"Sensitive {metafile['name']} Exposure",
                        description=analysis['description'],
                        severity=analysis['severity'],
                        cvss=analysis['cvss'],
                        url=file_url,
                        category=analysis['category'],
                        evidence=analysis['evidence'],
                        solution=self._get_solution(metafile['name']),
                        references=[
                            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles"
                        ]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur vérification {metafile['name']}: {e}")

    async def _analyze_metafile_content(self, filename: str, content: str, url: str) -> Dict:
        """
        Analyse le contenu d'un fichier meta
        """
        result = {
            'sensitive': False,
            'description': '',
            'severity': Severity.INFO,
            'cvss': 0.0,
            'category': 'info',
            'evidence': content[:500]
        }

        if filename == 'robots.txt':
            return await self._analyze_robots_txt(content, url)

        elif filename == 'sitemap.xml':
            return await self._analyze_sitemap_xml(content, url)

        elif filename in ['crossdomain.xml', 'clientaccesspolicy.xml']:
            return await self._analyze_crossdomain(content, url)

        elif filename == 'security.txt':
            return await self._analyze_security_txt(content, url)

        return result

    async def _analyze_robots_txt(self, content: str, url: str) -> Dict:
        """
        Analyse robots.txt
        """
        result = {
            'sensitive': True,
            'description': 'robots.txt found - may expose sensitive paths',
            'severity': Severity.LOW,
            'cvss': 2.0,
            'category': 'robots_txt',
            'evidence': content[:500]
        }

        paths = []
        for line in content.split('\n'):
            if line.lower().startswith('disallow:'):
                path = line[9:].strip()
                if path:
                    paths.append(path)

        if paths:
            result['paths'] = paths
            result['description'] = f"robots.txt exposes {len(paths)} disallowed paths"

            sensitive_paths = []
            for pattern in self.sensitive_robots_patterns:
                for path in paths:
                    if re.match(pattern, f"Disallow: {path}"):
                        sensitive_paths.append(path)
                        result['severity'] = Severity.MEDIUM
                        result['cvss'] = 4.0
                        result['category'] = 'sensitive_paths'

            if sensitive_paths:
                result['sensitive_paths'] = sensitive_paths
                result['description'] = f"robots.txt exposes sensitive paths: {', '.join(sensitive_paths[:5])}"

        return result

    async def _analyze_sitemap_xml(self, content: str, url: str) -> Dict:
        """
        Analyse sitemap.xml
        """
        result = {
            'sensitive': True,
            'description': 'sitemap.xml found - may expose all website URLs',
            'severity': Severity.INFO,
            'cvss': 1.0,
            'category': 'sitemap',
            'evidence': content[:500]
        }

        url_count = content.count('<loc>')
        if url_count > 0:
            result['url_count'] = url_count
            result['description'] = f"sitemap.xml exposes {url_count} URLs"

            sensitive_patterns = ['admin', 'backup', 'config', 'private']
            found = []
            for pattern in sensitive_patterns:
                if pattern in content.lower():
                    found.append(pattern)

            if found:
                result['severity'] = Severity.MEDIUM
                result['cvss'] = 3.0
                result['category'] = 'sensitive_urls'
                result['description'] = f"sitemap.xml contains sensitive URLs: {', '.join(found)}"

        return result

    async def _analyze_crossdomain(self, content: str, url: str) -> Dict:
        """
        Analyse crossdomain.xml
        """
        result = {
            'sensitive': True,
            'description': 'Cross-domain policy file found',
            'severity': Severity.MEDIUM,
            'cvss': 4.0,
            'category': 'crossdomain',
            'evidence': content[:500]
        }

        if 'domain="*"' in content:
            result['severity'] = Severity.HIGH
            result['cvss'] = 6.0
            result['description'] = 'Cross-domain policy allows access from any domain (security risk)'
        elif 'domain="*.com"' in content:
            result['severity'] = Severity.MEDIUM
            result['cvss'] = 5.0
            result['description'] = 'Cross-domain policy allows access from all .com domains'

        return result

    async def _analyze_security_txt(self, content: str, url: str) -> Dict:
        """
        Analyse security.txt
        """
        result = {
            'sensitive': False,
            'description': 'security.txt found - good security practice',
            'severity': Severity.INFO,
            'cvss': 0.0,
            'category': 'security_txt',
            'evidence': content[:500]
        }

        if 'Contact:' in content:
            result['description'] = 'security.txt contains security contact information'

        return result

    async def _check_path_access(self, vuln: Vulnerability) -> List[str]:
        """
        Vérifie si les chemins trouvés sont accessibles
        """
        accessed = []

        if hasattr(vuln, 'paths'):
            for path in vuln.paths[:5]:
                test_url = urllib.parse.urljoin(self.target, path)

                try:
                    response, status, headers = await self.http.get(test_url)

                    if status == 200:
                        accessed.append({
                            'path': path,
                            'status': status,
                            'size': len(response)
                        })

                except Exception as e:
                    continue

        return accessed

    def _get_solution(self, filename: str) -> str:
        """
        Retourne la solution selon le fichier
        """
        solutions = {
            'robots.txt': """
        Pour sécuriser robots.txt:
        1. Ne pas utiliser robots.txt pour cacher des chemins sensibles
        2. Utiliser l'authentification pour les zones sensibles
        3. Placer les fichiers sensibles hors du document root
        4. Vérifier que les chemins listés ne sont pas accessibles directement
        """,
            'sitemap.xml': """
        Pour sitemap.xml:
        1. Vérifier qu'aucune URL sensible n'est listée
        2. Utiliser des mots de passe pour les zones sensibles
        3. Ne pas inclure de paramètres de session dans les URLs
        """,
            'crossdomain.xml': """
        Pour crossdomain.xml:
        1. Limiter l'accès aux domaines de confiance uniquement
        2. Éviter d'utiliser "*" comme domaine autorisé
        3. N'autoriser que les méthodes nécessaires
        4. Si non utilisé, supprimer le fichier
        """,
            'security.txt': """
        Félicitations! security.txt est une bonne pratique.
        Vérifiez que:
        1. Les informations de contact sont à jour
        2. Le fichier est placé au bon endroit
        3. Il utilise le format standard
        """
        }

        return solutions.get(filename, "Supprimer les fichiers inutiles ou les protéger par authentification")

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': "Vérification manuelle des fichiers meta",
            'steps': [
                f"1. Accédez aux fichiers:",
                f" {self.target}/robots.txt",
                f" {self.target}/sitemap.xml",
                f" {self.target}/crossdomain.xml",
                "2. Analysez le contenu",
                "3. Pour les chemins dans robots.txt, essayez d'y accéder",
                "4. Vérifiez si les informations sont sensibles"
            ],
            'tools': [
                "curl: curl -I {target}/robots.txt",
                "Ouvrir dans le navigateur"
            ]
        }
