# modules/conf/conf_03.py
"""
WSTG-CONF-03: Test File Extensions Handling for Sensitive Information
OWASP Web Security Testing Guide v4.2
"""

import re
from typing import List, Dict
from urllib.parse import urljoin
from modules.base import BaseModule, Vulnerability, Severity
from core.exceptions import ModuleExecutionError


class WSTG_CONF_03(BaseModule):
    """
    Test les extensions de fichiers qui peuvent reveler des informations sensibles
    ou permettre l'execution de code non desire.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "File Extensions Handling"
        self.wstg_id = "WSTG-CONF-03"
        self.description = "Test for sensitive information in file extensions"

        self.dangerous_extensions = [
            # Extensions de sauvegarde et debug
            '.bak', '.old', '.orig', '.tmp', '.temp', '.swp', '.swo',
            '.~', '.save', '.copy', '.backup',
            # Extensions de configuration
            '.conf', '.config', '.cfg', '.ini', '.yaml', '.yml', '.toml',
            '.env', '.properties',
            # Extensions de code source
            '.php~', '.php.bak', '.php.old', '.asp~', '.jsp~',
            # Extensions de base de donnees
            '.sql', '.db', '.sqlite', '.mdb',
            # Archives
            '.tar', '.tar.gz', '.tgz', '.zip', '.7z', '.rar',
            # Logs
            '.log', '.trace', '.error', '.debug',
        ]

        self.test_files = [
            'index', 'login', 'admin', 'config', 'database',
            'wp-config', 'settings', 'app', 'main', 'server',
        ]

    async def scan(self) -> List[Vulnerability]:
        self.logger.info(f"[CONF-03] Scan extensions de fichiers sur {self.target}")
        try:
            # Tester chaque extension dangereuse
            for base_name in self.test_files[:5]:
                for ext in self.dangerous_extensions[:10]:
                    test_url = urljoin(self.target, f"{base_name}{ext}")
                    try:
                        response, status, headers = await self.http.get(test_url, allow_redirects=False)
                        if status == 200 and len(response) > 0:
                            severity = Severity.HIGH if ext in ['.sql', '.env', '.config', '.bak'] else Severity.MEDIUM
                            vuln = Vulnerability(
                                id=f"{self.wstg_id}-{len(self.results)+1}",
                                name=f"Fichier sensible accessible: {base_name}{ext}",
                                description=f"Le fichier '{base_name}{ext}' est accessible publiquement",
                                severity=severity,
                                cvss=6.0 if severity == Severity.HIGH else 4.0,
                                url=test_url,
                                evidence=f"HTTP {status} - Taille: {len(response)} octets",
                                solution=f"Restreindre l'acces aux fichiers avec l'extension {ext}",
                                type='file_exposure',
                                references=[
                                    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/03-Test_File_Extensions_Handling_for_Sensitive_Information"
                                ],
                                manual_check={
                                    'commands': [
                                        f"curl -v {test_url}",
                                        f"wget -q -O- {test_url} | head -50",
                                    ],
                                    'steps': [
                                        f"1. Acceder a: {test_url}",
                                        "2. Verifier si le fichier contient des donnees sensibles",
                                        "3. Documenter le contenu pour le rapport",
                                    ]
                                }
                            )
                            self.add_vulnerability(vuln)
                    except Exception:
                        pass

            return self.results
        except Exception as e:
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """Confirme les fichiers trouves en lisant leur contenu"""
        confirmed = []
        for vuln in self.results:
            try:
                response, status, _ = await self.http.get(vuln.url)
                if status == 200:
                    # Chercher des informations sensibles
                    sensitive_patterns = [
                        r'password\s*[:=]\s*\S+',
                        r'DB_PASSWORD\s*=\s*\S+',
                        r'secret\s*[:=]\s*\S+',
                        r'api[_-]?key\s*[:=]\s*\S+',
                    ]
                    for pattern in sensitive_patterns:
                        if re.search(pattern, response, re.IGNORECASE):
                            vuln.confirmed = True
                            vuln.severity = Severity.CRITICAL
                            vuln.cvss = 9.0
                            vuln.evidence = f"Donnees sensibles trouvees: {pattern}"
                            confirmed.append(vuln)
                            break
            except Exception:
                pass
        return confirmed
