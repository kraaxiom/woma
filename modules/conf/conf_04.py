# modules/conf/conf_04.py
"""
WSTG-CONF-04: Review Old Backup and Unreferenced Files
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_04(BaseModule):
    """
    Module de recherche des fichiers de backup et fichiers orphelins
    Détecte les fichiers oubliés qui peuvent contenir des informations sensibles
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Review Old Backup and Unreferenced Files"
        self.wstg_id = "WSTG-CONF-04"
        self.description = "Find backup files and unreferenced files containing sensitive information"

        # Patterns de fichiers de backup
        self.backup_patterns = [
        '{filename}.bak',
        '{filename}.old',
        '{filename}.orig',
        '{filename}.backup',
        '{filename}.copy',
        '{filename}.tmp',
        '{filename}.temp',
        '{filename}.swp',
        '{filename}.swo',
        '{filename}~',
        '{filename}.back',
        '{filename}.save',
        '{filename}.saved',
        '{filename}.backup1',
        '{filename}.backup2',
        'backup_{filename}',
        'copy_of_{filename}',
        '{filename}_backup',
        '{filename}_old',
        'old_{filename}'
        ]

        # Fichiers courants à vérifier
        self.common_files = [
        'index.php', 'index.html', 'index.asp', 'index.aspx', 'index.jsp',
        'default.php', 'default.asp', 'default.aspx', 'default.jsp',
        'home.php', 'home.html',
        'main.php', 'main.html',
        'wp-config.php', 'wp-config',
        'config.php', 'configuration.php', 'settings.php',
        'database.php', 'db.php',
        'connection.php', 'conn.php',
        'functions.php', 'includes.php',
        'header.php', 'footer.php',
        'style.css', 'main.css', 'styles.css',
        'script.js', 'main.js', 'app.js',
        '.htaccess', '.htpasswd',
        'web.config', 'robots.txt', 'sitemap.xml',
        '.env', '.env.local', '.env.production',
        'composer.json', 'package.json', 'bower.json',
        'Gemfile', 'requirements.txt', 'Pipfile',
        'README.md', 'INSTALL.txt', 'CHANGELOG.txt',
        'license.txt', 'COPYING.txt',
        'phpinfo.php', 'info.php', 'test.php'
        ]

        # Signatures de contenu sensible
        self.sensitive_signatures = {
        'database': [
        r'mysql_connect',
        r'mysqli_connect',
        r'new PDO',
        r'postgresql',
        r'mongodb',
        r'redis',
        r'db_username',
        r'db_password',
        r'db_name',
        r'DB_HOST',
        r'DB_USER',
        r'DB_PASS'
        ],
        'api_keys': [
        r'api_key',
        r'apikey',
        r'secret_key',
        r'secretkey',
        r'access_key',
        r'client_secret',
        r'password',
        r'passwd',
        r'pwd'
        ],
        'configuration': [
        r'define\(',
        r'$config',
        r'<?php',
        r'<configuration>',
        r'appsettings',
        r'<add key'
        ],
        'code': [
        r'function',
        r'class',
        r'public function',
        r'private function',
        r'protected function'
        ]
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Recherche des fichiers de backup
        """
        self.logger.info(f" Scan Backup Files sur {self.target}")

        try:
            # 1. Rechercher les backups des fichiers courants
            await self._check_common_backups()

            # 2. Rechercher les fichiers de versionnement
            await self._check_version_control()

            # 3. Rechercher les fichiers temporaires
            await self._check_temp_files()

            # 4. Analyser le contenu des fichiers trouvés
            await self._analyze_backup_content()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Extraction d'informations sensibles
        """
        self.logger.info(f" Exploitation Backup Files sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'sensitive_backup':
                # Extraire le contenu sensible
                content = await self._extract_sensitive_content(vuln)

                if content:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.sensitive_data = content
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _check_common_backups(self):
        """
        Vérifie les backups des fichiers courants
        """
        for filename in self.common_files:
            for pattern in self.backup_patterns:
                backup_name = pattern.replace('{filename}', filename)
                test_url = urllib.parse.urljoin(self.target, backup_name)

                try:
                    response, status, headers = await self.http.get(test_url)

                    if status == 200:
                        # Déterminer le type de fichier
                        file_type = self._classify_backup_file(backup_name, response)

                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-BACKUP-{len(self.vulnerabilities)+1}",
                        name="Backup File Found",
                        description=f"Backup file {backup_name} is accessible",
                        severity=Severity.HIGH if file_type == 'sensitive' else Severity.MEDIUM,
                        cvss=7.0 if file_type == 'sensitive' else 5.0,
                        url=test_url,
                        category='backup_file',
                        file_type=file_type,
                        evidence=f"Backup file found: {backup_name} (size: {len(response)} bytes)",
                        solution="Remove backup files from production server",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

                except Exception:
                    continue

    def _classify_backup_file(self, filename: str, content: str) -> str:
        """
        Classifie le type de fichier de backup
        """
        # Vérifier les signatures sensibles
        for sig_type, patterns in self.sensitive_signatures.items():
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 'sensitive'

        # Par extension
        if filename.endswith(('.php', '.asp', '.aspx', '.jsp', '.py', '.rb', '.pl')):
            return 'source'
        elif filename.endswith(('.sql', '.dump', '.csv')):
            return 'data'
        elif filename.endswith(('.conf', '.config', '.ini', '.env')):
            return 'configuration'
        else:
            return 'unknown'

    async def _check_version_control(self):
        """
        Vérifie les fichiers de versionnement (.git, .svn, etc.)
        """
        vc_dirs = [
        '.git/',
        '.git/config',
        '.git/HEAD',
        '.git/index',
        '.git/logs/HEAD',
        '.svn/',
        '.svn/entries',
        '.svn/wc.db',
        '.hg/',
        '.hg/store',
        '.bzr/',
        '.bzr/README',
        '.cvs/',
        'CVS/',
        'CVS/Entries'
        ]

        for vc_path in vc_dirs:
            test_url = urllib.parse.urljoin(self.target, vc_path)

            try:
                response, status, headers = await self.http.get(test_url)

                if status == 200:
                    severity = Severity.CRITICAL if '.git' in vc_path else Severity.HIGH

                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-VC-{len(self.vulnerabilities)+1}",
                    name="Version Control System Exposed",
                    description=f"Version control directory/file exposed: {vc_path}",
                    severity=severity,
                    cvss=8.0 if '.git' in vc_path else 7.0,
                    url=test_url,
                    category='version_control',
                    evidence=f"VCS file {vc_path} accessible",
                    solution="Remove .git and other VCS directories from webroot",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception:
                continue

    async def _check_temp_files(self):
        """
        Vérifie les fichiers temporaires courants
        """
        temp_patterns = [
        'php*.tmp',
        '*.swp',
        '*.swo',
        '*.tmp',
        '*.temp',
        '~$*',
        '*.log',
        'error_log',
        'access.log',
        'debug.log'
        ]

        # Tester des noms spécifiques
        temp_files = [
        '/tmp/php_errors.log',
        '/tmp/error.log',
        '/tmp/debug.log',
        '/tmp/session.tmp',
        '/var/log/apache2/access.log',
        '/var/log/nginx/access.log',
        '/logs/error.log',
        '/logs/access.log',
        '/temp/session_data',
        '/cache/site_cache'
        ]

        for temp_file in temp_files:
            test_url = urllib.parse.urljoin(self.target, temp_file)

            try:
                response, status, headers = await self.http.get(test_url)

                if await self.looks_found(test_url, status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-TEMP-{len(self.vulnerabilities)+1}",
                    name="Temporary File Exposed",
                    description=f"Temporary/log file {temp_file} is accessible",
                    severity=Severity.MEDIUM,
                    cvss=5.0,
                    url=test_url,
                    category='temp_file',
                    evidence=f"Temp file found: {temp_file} (size: {len(response)} bytes)",
                    solution="Store temporary files outside webroot",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

            except Exception:
                continue

    async def _analyze_backup_content(self):
        """
        Analyse le contenu des fichiers de backup trouvés
        """
        for vuln in self.vulnerabilities:
            if vuln.category in ['backup_file', 'temp_file', 'version_control']:
                try:
                    response, status, headers = await self.http.get(vuln.url)

                    # Chercher des informations sensibles
                    sensitive_found = []

                    for sig_type, patterns in self.sensitive_signatures.items():
                        for pattern in patterns:
                            if re.search(pattern, response, re.IGNORECASE):
                                sensitive_found.append(sig_type)
                                break

                    if sensitive_found:
                        vuln.severity = Severity.CRITICAL
                        vuln.cvss = 9.0
                        vuln.sensitive_types = sensitive_found
                        vuln.evidence = f"Contains sensitive data: {', '.join(sensitive_found)}"

                except Exception:
                    continue

    async def _extract_sensitive_content(self, vuln: Vulnerability) -> Optional[Dict]:
        """
        Extrait le contenu sensible d'un fichier
        """
        try:
            response, status, headers = await self.http.get(vuln.url)

            extracted = {}

            # Extraire les credentials
            cred_patterns = [
            (r'(DB_PASSWORD|DB_PASS|MYSQL_PWD|PASSWORD)\s*=\s*["\']?([^"\'\s]+)["\']?', 'password'),
            (r'(DB_USER|DB_USERNAME|USERNAME)\s*=\s*["\']?([^"\'\s]+)["\']?', 'username'),
            (r'(API_KEY|SECRET_KEY|APP_KEY)\s*=\s*["\']?([^"\'\s]+)["\']?', 'api_key'),
            (r'(mysql_connect|mysqli_connect)\s*\(\s*["\']([^"\']+)["\']', 'db_connection')
            ]

            for pattern, key in cred_patterns:
                matches = re.findall(pattern, response, re.IGNORECASE)
                if matches:
                    extracted[key] = matches[0]

            return extracted if extracted else None

        except Exception:
            return None

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Testez les fichiers de backup courants:",
        " curl -I https://target/index.php.bak",
        " curl -I https://target/config.php.old",
        " curl -I https://target/.env",
        "2. Vérifiez les fichiers de versionnement:",
        " curl -I https://target/.git/config",
        " curl -I https://target/.svn/entries",
        "3. Téléchargez et inspectez les fichiers suspects",
        "4. Cherchez des mots de passe ou clés API"
        ],
        'tools': f"""
# Scan de fichiers backup
gobuster dir -u {self.target} -w backup_wordlist.txt -x bak,old,backup,swp,tmp

# Vérification manuelle
curl -I {self.target}/.git/config
curl -I {self.target}/wp-config.php.bak
curl -I {self.target}/.env
curl -I {self.target}/database.sql

# Téléchargement et analyse
curl {self.target}/.env > env_file.txt
cat env_file.txt | grep -E "PASSWORD|API_KEY|SECRET"
        """
        }
