# modules/athn/athn_02.py
"""
WSTG-ATHN-02: Testing for Default Credentials
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import asyncio
import re
from typing import List, Dict, Optional
import urllib.parse
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHN_02(BaseModule):
    """
    Module de test des identifiants par défaut
    Détecte les comptes avec mots de passe par défaut
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Default Credentials"
        self.wstg_id = "WSTG-ATHN-02"
        self.description = "Test for default credentials on common interfaces"

        # Base de données d'identifiants par défaut
        self.default_credentials = [
        # Applications web
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', '123456'),
        ('admin', '1234'),
        ('admin', 'pass'),
        ('administrator', 'administrator'),
        ('administrator', 'admin'),
        ('root', 'root'),
        ('root', 'toor'),
        ('root', 'password'),
        ('user', 'user'),
        ('user', 'password'),
        ('guest', 'guest'),
        ('test', 'test'),
        ('demo', 'demo'),
        ('manager', 'manager'),

        # Bases de données
        ('root', ''),
        ('root', 'root'),
        ('mysql', 'mysql'),
        ('postgres', 'postgres'),
        ('oracle', 'oracle'),
        ('sa', ''),
        ('sa', 'sa'),

        # CMS
        ('admin', 'admin'),
        ('wpadmin', 'wpadmin'),
        ('joomla', 'joomla'),
        ('drupal', 'drupal'),

        # Équipements réseau
        ('admin', 'admin'),
        ('admin', 'password'),
        ('cisco', 'cisco'),
        ('cisco', 'password'),
        ('enable', 'enable'),
        ('pfsense', 'pfsense'),
        ('ubnt', 'ubnt'),

        # Serveurs
        ('tomcat', 'tomcat'),
        ('tomcat', 's3cret'),
        ('manager', 'manager'),
        ('jenkins', 'jenkins'),
        ('jenkins', 'password')
        ]

        # Interfaces d'administration par technologie
        self.admin_interfaces = {
        'generic': [
        '/admin', '/administrator', '/admin/login',
        '/login', '/auth', '/signin'
        ],
        'wordpress': [
        '/wp-admin', '/wp-login.php'
        ],
        'joomla': [
        '/administrator'
        ],
        'drupal': [
        '/user/login', '/user'
        ],
        'tomcat': [
        '/manager/html', '/manager/status'
        ],
        'jenkins': [
        '/jenkins', '/jenkins/login'
        ],
        'phpmyadmin': [
        '/phpmyadmin', '/pma'
        ],
        'mysql': [
        '/mysql', '/mysqladmin'
        ]
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des identifiants par défaut
        """
        self.logger.info(f" Scan Default Credentials sur {self.target}")

        try:
            # 1. Découvrir les interfaces d'administration
            admin_urls = await self._discover_admin_interfaces()
            self.logger.info(f" {len(admin_urls)} interfaces admin trouvées")

            # 2. Tester les identifiants par défaut
            for admin_url in admin_urls:
                await self._test_default_credentials(admin_url)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Connexion avec identifiants par défaut
        """
        self.logger.info(f" Exploitation Default Credentials sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'default_credentials':
                # Vérifier si les identifiants fonctionnent toujours
                login_success = await self._verify_default_credentials(vuln)

                if login_success:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _discover_admin_interfaces(self) -> List[str]:
        """
        Découvre les interfaces d'administration
        """
        discovered = []

        all_paths = []
        for tech, paths in self.admin_interfaces.items():
            for path in paths:
                all_paths.append((tech, path))

        async def check_admin_path(tech, path):
            test_url = urllib.parse.urljoin(self.target, path)
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if status != 404:
                    discovered.append({
                    'url': test_url,
                    'tech': tech,
                    'status': status,
                    'title': self._extract_title(response)
                    })
            except Exception:
                pass

        await asyncio.gather(*[check_admin_path(t, p) for t, p in all_paths], return_exceptions=True)

        return discovered

    def _extract_title(self, html: str) -> Optional[str]:
        """
        Extrait le titre de la page
        """
        title_match = re.search(r'<title>(.*?)</title>', html, re.IGNORECASE)
        if title_match:
            return title_match.group(1)
        return None

    async def _test_default_credentials(self, admin_info: Dict):
        """
        Teste les identifiants par défaut sur une interface
        """
        admin_url = admin_info['url']
        tech = admin_info['tech']

        # Filtrer les identifiants selon la technologie
        relevant_creds = self.default_credentials

        for username, password in relevant_creds:
            try:
                # Déterminer la méthode de soumission
                if 'wp-login' in admin_url:
                    # WordPress
                    data = {
                    'log': username,
                    'pwd': password,
                    'wp-submit': 'Log In',
                    'redirect_to': self.target
                    }
                elif 'manager/html' in admin_url:
                    # Tomcat
                    auth = hashlib.basic_auth(username, password)
                    response, status, headers = await self.http.get(
                    admin_url,
                    headers={'Authorization': auth}
                    )
            except Exception:
                    pass
            else:
                # Formulaire générique
                data = {
                'username': username,
                'password': password,
                'login': 'submit'
                }

                # Envoyer la requête
                if 'Authorization' in locals():
                    # Déjà envoyé
                    pass
                else:
                    response, status, headers = await self.http.post(admin_url, data=data)

                    # Analyser la réponse
                    if self._is_login_successful(response, status):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-DEFAULT-{len(self.vulnerabilities)+1}",
                        name="Default Credentials Found",
                        description=f"Default credentials {username}/{password} work on {admin_url}",
                        severity=Severity.CRITICAL,
                        cvss=9.5,
                        url=admin_url,
                        category='default_credentials',
                        tech=tech,
                        username=username,
                        password=password,
                        evidence=f"Successful login with {username}/{password}",
                        solution="Change all default passwords immediately",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

# WOMA_FIXED:                     except Exception as e:
                        continue

    def _is_login_successful(self, response: str, status: int) -> bool:
        """
        Détermine si une tentative de login a réussi
        """
        if status in [301, 302, 303, 307, 308]:
            return True

        if status == 200:
            failure_indicators = [
            'invalid', 'incorrect', 'error', 'failed',
            'wrong', 'not found', 'denied', 'forbidden'
            ]
            response_lower = response.lower()
            for indicator in failure_indicators:
                if indicator in response_lower:
                    return False

            success_indicators = [
            'dashboard', 'welcome', 'admin', 'panel',
            'logged in', 'success', 'redirect'
            ]
            for indicator in success_indicators:
                if indicator in response_lower:
                    return True

        return False

    async def _verify_default_credentials(self, vuln: Vulnerability) -> bool:
        """
        Vérifie si les identifiants par défaut fonctionnent toujours
        """
        username = vuln.username
        password = vuln.password
        url = vuln.url

        try:
            data = {'username': username, 'password': password}
            response, status, headers = await self.http.post(url, data=data)

            return self._is_login_successful(response, status)

        except Exception as e:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à: {vuln.url}",
        f"2. Essayez de vous connecter avec:",
        f" Username: {vuln.username}",
        f" Password: {vuln.password}",
        "3. Si la connexion réussit, changez immédiatement ce mot de passe",
        "4. Vérifiez les autres comptes par défaut"
        ],
        'tools': f"""
        # Test avec curl
        curl -X POST -d "username={vuln.username}&password={vuln.password}" {vuln.url}

        # Test avec authentification HTTP
        curl -u {vuln.username}:{vuln.password} {vuln.url}

        # Scan avec hydra (hors ligne)
        hydra -l {vuln.username} -P common-passwords.txt {self._extract_hostname(self.target)} http-post-form "{vuln.url}:username=^USER^&password=^PASS^:F=invalid"
        """
        }

    def _extract_hostname(self, url: str) -> str:
        """
        Extrait le hostname de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.netloc or parsed.path
        if ':' in hostname:
            hostname = hostname.split(':')[0]
            return hostname