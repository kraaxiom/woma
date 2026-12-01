# modules/conf/conf_09.py
"""
WSTG-CONF-09: Test File Permissions
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_09(BaseModule):
    """
    Module de test des permissions de fichiers
    Vérifie les fichiers accessibles inappropriés
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test File Permissions"
        self.wstg_id = "WSTG-CONF-09"
        self.description = "Test file and directory permissions"

        # Fichiers système sensibles
        self.system_files = [
        # Linux/Unix
        '/etc/passwd',
        '/etc/shadow',
        '/etc/hosts',
        '/etc/hostname',
        '/etc/issue',
        '/etc/issue.net',
        '/etc/group',
        '/etc/gshadow',
        '/etc/network/interfaces',
        '/etc/resolv.conf',
        '/etc/crontab',
        '/etc/sudoers',
        '/etc/ssh/sshd_config',
        '/etc/ssh/ssh_config',
        '/root/.bashrc',
        '/root/.bash_history',
        '/root/.ssh/id_rsa',
        '/root/.ssh/id_rsa.pub',
        '/root/.ssh/authorized_keys',
        '/home/*/.bashrc',
        '/home/*/.bash_history',
        '/home/*/.ssh/id_rsa',
        '/var/log/auth.log',
        '/var/log/syslog',
        '/var/log/apache2/access.log',
        '/var/log/apache2/error.log',
        '/var/log/nginx/access.log',
        '/var/log/nginx/error.log',
        '/var/log/mysql/error.log',
        '/proc/self/environ',
        '/proc/self/cmdline',
        '/proc/version',
        '/proc/cpuinfo',
        '/proc/meminfo'
        ]

        # Fichiers système Windows
        self.windows_files = [
        '/windows/win.ini',
        '/windows/system32/drivers/etc/hosts',
        '/windows/system32/config/sam',
        '/windows/repair/sam',
        '/windows/repair/system',
        '/windows/repair/software',
        '/windows/repair/security',
        '/boot.ini',
        '/autoexec.bat',
        '/config.sys',
        '/pagefile.sys',
        '/php.ini',
        '/web.config',
        '/applicationHost.config',
        '/machine.config'
        ]

        # Fichiers applicatifs sensibles
        self.app_files = [
        '/.env',
        '/.env.local',
        '/.env.production',
        '/.env.development',
        '/config.php',
        '/configuration.php',
        '/settings.py',
        '/settings.json',
        '/appsettings.json',
        '/web.config',
        '/.htaccess',
        '/.htpasswd',
        '/composer.json',
        '/package.json',
        '/Gemfile',
        '/requirements.txt',
        '/Pipfile',
        '/database.yml',
        '/config/database.yml',
        '/wp-config.php',
        '/wp-config',
        '/wp-config.php.bak',
        '/wp-config.old',
        '/config/db.php',
        '/config/database.php'
        ]

        # Réperoires sensibles
        self.sensitive_dirs = [
        '/backup',
        '/backups',
        '/admin',
        '/private',
        '/secure',
        '/internal',
        '/secret',
        '/conf',
        '/config',
        '/configuration',
        '/install',
        '/setup',
        '/uploads',
        '/files',
        '/docs',
        '/documentation',
        '/logs',
        '/log',
        '/tmp',
        '/temp',
        '/cache',
        '/sessions',
        '/data',
        '/db',
        '/database'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test des permissions de fichiers
        """
        self.logger.info(f" Scan File Permissions sur {self.target}")

        try:
            # 1. Vérifier les fichiers système
            await self._check_system_files()

            # 2. Vérifier les fichiers applicatifs
            await self._check_app_files()

            # 3. Vérifier les répertoires sensibles
            await self._check_sensitive_dirs()

            # 4. Vérifier les permissions d'écriture
            await self._test_write_permissions()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Lecture/écriture de fichiers
        """
        self.logger.info(f" Exploitation File Permissions sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'writable_file':
                # Tenter d'écrire un fichier
                written = await self._attempt_file_write(vuln)

                if written:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _check_system_files(self):
        """
        Vérifie l'accès aux fichiers système
        """
        for system_file in self.system_files:
            test_url = urllib.parse.urljoin(self.target, system_file)

            try:
                response, status, headers = await self.http.get(test_url)

                if await self.looks_found(test_url, status, response):
                    # Analyser le contenu
                    content_type = headers.get('content-type', '')

                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-SYS-{len(self.vulnerabilities)+1}",
                    name="System File Accessible",
                    description=f"System file {system_file} is accessible",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=test_url,
                    category='system_file',
                    evidence=f"File accessible (size: {len(response)} bytes)",
                    solution="Restrict access to system files",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _check_app_files(self):
        """
        Vérifie l'accès aux fichiers applicatifs sensibles
        """
        for app_file in self.app_files:
            test_url = urllib.parse.urljoin(self.target, app_file)

            try:
                response, status, headers = await self.http.get(test_url)

                if await self.looks_found(test_url, status, response):
                    severity = Severity.CRITICAL if '.env' in app_file else Severity.HIGH
                    cvss = 9.0 if '.env' in app_file else 7.0

                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-APP-{len(self.vulnerabilities)+1}",
                    name="Application File Accessible",
                    description=f"Application file {app_file} is accessible",
                    severity=severity,
                    cvss=cvss,
                    url=test_url,
                    category='app_file',
                    evidence=f"File accessible (size: {len(response)} bytes)",
                    solution="Restrict access to application files",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _check_sensitive_dirs(self):
        """
        Vérifie l'accès aux répertoires sensibles
        """
        for directory in self.sensitive_dirs:
            test_url = urllib.parse.urljoin(self.target, directory)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    # Vérifier si le directory listing est activé
                    if 'Index of' in response or 'Parent Directory' in response:
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-DIR-{len(self.vulnerabilities)+1}",
                        name="Directory Listing Enabled",
                        description=f"Directory listing enabled for {directory}",
                        severity=Severity.MEDIUM,
                        cvss=5.0,
                        url=test_url,
                        category='directory_listing',
                        evidence=f"Directory {directory} shows file listing",
                        solution="Disable directory listing",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                    else:
                        # Page personnalisée mais répertoire accessible
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-DIR-{len(self.vulnerabilities)+1}",
                        name="Sensitive Directory Accessible",
                        description=f"Sensitive directory {directory} is accessible",
                        severity=Severity.MEDIUM,
                        cvss=4.0,
                        url=test_url,
                        category='sensitive_dir',
                        evidence=f"Directory {directory} returns status {status}",
                        solution="Restrict access to sensitive directories",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

                    pass

            except Exception as e:
                continue

    async def _test_write_permissions(self):
        """
        Teste les permissions d'écriture
        """
        test_paths = [
        '/test-woma.txt',
        '/uploads/test-woma.txt',
        '/temp/test-woma.txt',
        '/tmp/test-woma.txt',
        '/images/test-woma.txt'
        ]

        for path in test_paths:
            test_url = urllib.parse.urljoin(self.target, path)

            try:
                # Tester avec PUT
                response, status, headers = await self.http.request(
                'PUT',
                test_url,
                data='WOMA security test',
                headers={'Content-Type': 'text/plain'}
                )

                if status in [200, 201, 204]:
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-WRITE-{len(self.vulnerabilities)+1}",
                    name="Writeable File Location",
                    description=f"File can be written to {path} via PUT",
                    severity=Severity.CRITICAL,
                    cvss=9.0,
                    url=test_url,
                    category='writable_file',
                    evidence=f"PUT to {path} returned status {status}",
                    solution="Disable write permissions on web directories",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception as e:
                continue

    async def _attempt_file_write(self, vuln: Vulnerability) -> bool:
        """
        Tente d'écrire un fichier
        """
        try:
            # Tenter d'écrire un fichier de test
            response, status, headers = await self.http.request(
            'PUT',
            vuln.url,
            data='WOMA security test - confirmed',
            headers={'Content-Type': 'text/plain'}
            )

            return status in [200, 201, 204]

        except Exception as e:
            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Testez l'accès aux fichiers système:",
        f" curl {self.target}/etc/passwd",
        f" curl {self.target}/.env",
        f" curl {self.target}/web.config",
        "2. Vérifiez les répertoires sensibles:",
        f" curl {self.target}/backup/",
        f" curl {self.target}/admin/",
        "3. Testez les permissions d'écriture:",
        f" curl -X PUT -d 'test' {self.target}/test.txt",
        "4. Vérifiez le directory listing"
        ],
        'tools': f"""
# Test accès fichiers
curl -I {self.target}/etc/passwd
curl -I {self.target}/.env
curl -I {self.target}/wp-config.php

# Test répertoires
curl {self.target}/backup/
curl {self.target}/admin/

# Test écriture
curl -X PUT -d 'test' {self.target}/test.txt
curl {self.target}/test.txt

# Test méthode OPTIONS pour voir les permissions
curl -X OPTIONS {self.target} -v
        """
        }