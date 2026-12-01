# modules/conf/conf_05.py
"""
WSTG-CONF-05: Enumerate Infrastructure and Application Admin Interfaces
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_05(BaseModule):
    """
    Module d'énumération des interfaces d'administration
    Découvre les panneaux d'admin, consoles de gestion, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Enumerate Admin Interfaces"
        self.wstg_id = "WSTG-CONF-05"
        self.description = "Discover administrative interfaces and management consoles"

        # Chemins d'administration courants
        self.admin_paths = [
        # Chemins génériques
        '/admin', '/administrator', '/adm', '/adminarea', '/admincp',
        '/backend', '/backoffice', '/cpanel', '/controlpanel', '/cp',
        '/dashboard', '/management', '/manager', '/panel', '/secure',
        '/sysadmin', '/system', '/webadmin', '/webconsole', '/wp-admin',

        # Applications spécifiques
        '/phpmyadmin', '/phpPgAdmin', '/phpMyAdmin', '/pma', '/adminer',
        '/mysql', '/mysqladmin', '/phpldapadmin', '/ldapadmin',
        '/tomcat-manager', '/manager/html', '/host-manager', '/jmx-console',
        '/jenkins', '/hudson', '/sonar', '/nexus', '/artifactory',
        '/grafana', '/kibana', '/prometheus', '/alertmanager',
        '/portainer', '/rancher', '/kubernetes', '/k8s', '/dashboard',
        '/rabbitmq', '/management', '/mq', '/activemq',
        '/solr', '/elasticsearch-head', '/cerebro',
        '/zabbix', '/nagios', '/icinga', '/monitoring', '/munin',
        '/cacti', '/observium', '/librenms', '/netdata',
        '/pfsense', '/opnsense', '/mikrotik', '/routeros',
        '/cgi-bin', '/cgi', '/cgiwrap', '/cgi-bin/admin',

        # Frameworks
        '/laravel-admin', '/adminer', '/nova', '/voyager',
        '/django-admin', '/admin/login', '/admin/dashboard',
        '/rails/admin', '/activeadmin', '/administrate',
        '/symfony/admin', '/easyadmin', '/sonata-admin',
        '/cakephp/admin', '/croogo/admin',
        '/yii/admin', '/yii2-admin', '/admin/gii',
        '/codeigniter/admin', '/ci-admin',

        # CMS
        '/wp-admin', '/wp-login.php', '/wp-admin/admin-ajax.php',
        '/administrator', '/joomla/administrator', '/admin/index.php',
        '/drupal/admin', '/user', '/user/login', '/user/register',
        '/magento/admin', '/adminhtml', '/index.php/admin',
        '/prestashop/admin', '/admin1234', '/admin-dev',
        '/shopware/admin', '/backend', '/shopware-backend',
        '/typo3/typo3', '/typo3/index.php', '/typo3/backend',
        '/concrete5/index.php/dashboard', '/ccm/system',
        '/silverstripe/admin', '/admin/pages', '/admin/assets',
        '/expressionengine/admin.php', '/ee-admin',
        '/craft/admin', '/craft/dashboard', '/index.php/admin',
        '/october/backend', '/backend/backend',
        '/modx/manager', '/manager/index.php', '/MODX',
        '/datalifeengine/admin.php', '/dle-admin',
        '/bitrix/admin', '/bitrix/panel', '/bitrix/bitrix'
        ]

        # Signatures d'interface admin
        self.admin_signatures = {
        'login_form': [
        r'<form.*?login',
        r'<form.*?signin',
        r'type="password"',
        r'name="username"',
        r'name="password"',
        r'<input.*?type="password"'
        ],
        'admin_titles': [
        'Admin',
        'Administration',
        'Control Panel',
        'Dashboard',
        'Management',
        '后台管理',
        '管理员'
        ],
        'cms_signatures': {
        'wordpress': ['wp-admin', 'wp-login', 'wordpress_logged_in'],
        'joomla': ['joomla', 'administrator', 'Joomla'],
        'drupal': ['drupal', 'Drupal.settings', 'SESS'],
        'magento': ['magento', 'Magento', 'form_key'],
        'prestashop': ['prestashop', 'PrestaShop', 'id_employee']
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Découverte des interfaces d'administration
        """
        self.logger.info(f" Scan Admin Interfaces sur {self.target}")

        try:
            # 1. Tester les chemins d'administration
            await self._test_admin_paths()

            # 2. Analyser les pages trouvées
            await self._analyze_admin_pages()

            # 3. Tester les accès par défaut
            await self._test_default_credentials()

            # 4. Rechercher les fichiers d'installation
            await self._check_install_files()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Tentative de connexion admin
        """
        self.logger.info(f" Exploitation Admin Interfaces sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'admin_interface':
                # Tenter une connexion avec identifiants par défaut
                login_success = await self._attempt_admin_login(vuln)

                if login_success:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _test_admin_paths(self):
        """
        Teste les chemins d'administration potentiels
        """
        for path in self.admin_paths:
            test_url = urllib.parse.urljoin(self.target, path)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    # Analyser la page
                    is_admin, admin_type = self._is_admin_page(response, path)

                    if is_admin:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-ADMIN-{len(self.vulnerabilities)+1}",
                        name="Admin Interface Found",
                        description=f"Admin interface found at {path}",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=test_url,
                        category='admin_interface',
                        admin_type=admin_type,
                        evidence=f"Admin page accessible: {path}",
                        solution="Protect admin interfaces with strong authentication",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

                elif status == 401 or status == 403:
                    # Interface protégée
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-PROT-{len(self.vulnerabilities)+1}",
                    name="Protected Admin Interface",
                    description=f"Protected admin interface at {path} (HTTP {status})",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=test_url,
                    category='protected_interface',
                    evidence=f"Admin path {path} requires authentication",
                    solution="Ensure strong passwords and 2FA",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception:
                continue

    def _is_admin_page(self, content: str, path: str) -> tuple:
        """
        Détermine si une page est une interface d'administration
        """
        content_lower = content.lower()

        # Compter les signatures
        signature_count = 0
        for pattern in self.admin_signatures['login_form']:
            if re.search(pattern, content_lower):
                signature_count += 1

        for title in self.admin_signatures['admin_titles']:
            if title.lower() in content_lower:
                signature_count += 2

        # Identifier le CMS
        detected_cms = None
        for cms, signatures in self.admin_signatures['cms_signatures'].items():
            for sig in signatures:
                if sig in content_lower:
                    detected_cms = cms
                    signature_count += 3
                    break

        return signature_count >= 2, detected_cms

    async def _analyze_admin_pages(self):
        """
        Analyse approfondie des pages admin trouvées
        """
        for vuln in self.vulnerabilities:
            if vuln.category == 'admin_interface':
                try:
                    response, status, headers = await self.http.get(vuln.url)

                    # Chercher des informations utiles
                    info = {
                    'cms': vuln.admin_type,
                    'version': self._extract_version(response),
                    'login_field': self._find_login_field(response),
                    'has_csrf': self._check_csrf_protection(response)
                    }

                    vuln.admin_info = info

                except Exception:
                    continue

    def _extract_version(self, content: str) -> Optional[str]:
        """
        Extrait la version du CMS
        """
        version_patterns = [
        r'wordpress[_\s]+([0-9.]+)',
        r'joomla[_\s]+([0-9.]+)',
        r'drupal[_\s]+([0-9.]+)',
        r'magento[_\s]+([0-9.]+)',
        r'version=([0-9.]+)',
        r'v([0-9.]+)'
        ]

        for pattern in version_patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                return match.group(1)

        return None

    def _find_login_field(self, content: str) -> Optional[str]:
        """
        Trouve le champ de login principal
        """
        patterns = [
        r'name=["\'](username|user|login|email)["\']',
        r'id=["\'](username|user|login|email)["\']',
        r'placeholder=["\'](Username|User|Login|Email)'
        ]

        for pattern in patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                return match.group(1)

        return None

    def _check_csrf_protection(self, content: str) -> bool:
        """
        Vérifie la présence de protection CSRF
        """
        csrf_patterns = [
        r'csrf',
        r'token',
        r'nonce',
        r'form_key',
        r'__RequestVerificationToken'
        ]

        for pattern in csrf_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True

        return False

    async def _test_default_credentials(self):
        """
        Teste les identifiants par défaut sur les interfaces admin
        """
        default_creds = [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', '123456'),
        ('admin', '1234'),
        ('administrator', 'administrator'),
        ('root', 'root'),
        ('root', 'password'),
        ('user', 'user'),
        ('test', 'test'),
        ('guest', 'guest'),
        ('demo', 'demo')
        ]

        for vuln in self.vulnerabilities:
            if vuln.category == 'admin_interface':
                for username, password in default_creds[:5]: # Limiter
                    try:
                        data = {
                        'username': username,
                        'password': password
                        }

                        response, status, headers = await self.http.post(
                        vuln.url,
                        data=data
                        )

                        if 'incorrect' not in response.lower() and 'invalid' not in response.lower():
                            if status == 200 and len(response) > 100:
                                vuln.default_creds = f"{username}:{password}"
                                break

                    except Exception:
                        continue

    async def _check_install_files(self):
        """
        Vérifie la présence de fichiers d'installation
        """
        install_files = [
        '/install.php', '/install/',
        '/setup.php', '/setup/',
        '/configure.php', '/configure/',
        '/wp-admin/install.php',
        '/install/index.php',
        '/installation/',
        '/installer.php',
        '/setup/index.php',
        '/install.sql',
        '/schema.sql',
        '/database.sql',
        '/install.lock',
        '/installed.lock'
        ]

        for install_file in install_files:
            test_url = urllib.parse.urljoin(self.target, install_file)

            try:
                response, status, headers = await self.http.get(test_url)

                if await self.looks_found(test_url, status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-INSTALL-{len(self.vulnerabilities)+1}",
                    name="Installation File Exposed",
                    description=f"Installation file {install_file} is accessible",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=test_url,
                    category='install_file',
                    evidence=f"Install file found: {install_file}",
                    solution="Remove installation files after setup",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception:
                continue

    async def _attempt_admin_login(self, vuln: Vulnerability) -> bool:
        """
        Tente une connexion à l'interface admin
        """
        if hasattr(vuln, 'default_creds'):
            username, password = vuln.default_creds.split(':')

            try:
                data = {'username': username, 'password': password}
                response, status, headers = await self.http.post(vuln.url, data=data)

                # Vérifier si connecté
                if 'dashboard' in response.lower() or 'admin' in response.lower():
                    return True

            except Exception:
                pass

        return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez à: {vuln.url}",
        "2. Essayez les identifiants par défaut:",
        " - admin/admin",
        " - admin/password",
        " - root/root",
        " - administrator/administrator",
        "3. Vérifiez les fichiers d'installation:",
        f" {self.target}/install.php",
        f" {self.target}/setup.php"
        ],
        'tools': f"""
# Test d'accès admin
curl -I {vuln.url}

# Test d'identifiants par défaut
curl -X POST -d "username=admin&password=admin" {vuln.url}
curl -X POST -d "username=root&password=root" {vuln.url}

# Vérification des fichiers d'installation
curl -I {self.target}/install.php
curl -I {self.target}/setup.php
curl -I {self.target}/install.sql
        """
        }
