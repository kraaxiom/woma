# modules/clnt/clnt_06.py
"""
WSTG-CLNT-06: Testing for Client-side Resource Manipulation
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CLNT_06(BaseModule):
    """
    Module de test de la manipulation des ressources côté client
    Détecte si les ressources (scripts, images, etc.) peuvent être manipulées
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Client-side Resource Manipulation"
        self.wstg_id = "WSTG-CLNT-06"
        self.description = "Test if client-side resources can be manipulated"

        # Types de ressources
        self.resource_types = {
        'script': {
        'tag': 'script',
        'attribute': 'src',
        'dangerous': True
        },
        'link': {
        'tag': 'link',
        'attribute': 'href',
        'dangerous': True
        },
        'img': {
        'tag': 'img',
        'attribute': 'src',
        'dangerous': False
        },
        'iframe': {
        'tag': 'iframe',
        'attribute': 'src',
        'dangerous': True
        },
        'embed': {
        'tag': 'embed',
        'attribute': 'src',
        'dangerous': True
        },
        'object': {
        'tag': 'object',
        'attribute': 'data',
        'dangerous': True
        },
        'source': {
        'tag': 'source',
        'attribute': 'src',
        'dangerous': False
        },
        'video': {
        'tag': 'video',
        'attribute': 'src',
        'dangerous': False
        },
        'audio': {
        'tag': 'audio',
        'attribute': 'src',
        'dangerous': False
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des manipulations de ressources
        """
        self.logger.info(f" Scan Resource Manipulation sur {self.target}")

        try:
            # 1. Récupérer le HTML
            response, status, headers = await asyncio.wait_for(self.http.get(self.target), timeout=5)

            # 2. Analyser les ressources
            for resource_type, config in self.resource_types.items():
                await self._analyze_resources(response, resource_type, config)

            # 3. Tester la manipulation des chemins
            await self._test_path_manipulation()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Chargement de ressources malveillantes
        """
        self.logger.info(f" Exploitation Resource Manipulation sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'resource_manipulation':
                # Tenter de charger une ressource malveillante
                loaded = await self._attempt_malicious_load(vuln)

                if loaded:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _analyze_resources(self, html: str, resource_type: str, config: Dict):
        """
        Analyse les ressources d'un type spécifique
        """
        tag = config['tag']
        attribute = config['attribute']
        dangerous = config['dangerous']

        pattern = rf'<{tag}[^>]*{attribute}=["\']([^"\']+)["\'][^>]*>'
        matches = re.findall(pattern, html, re.IGNORECASE)

        for match in matches:
            # Analyser l'URL de la ressource
            issues = self._analyze_resource_url(match, resource_type)

            if issues:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-{resource_type}-{len(self.vulnerabilities)+1}",
                name=f"Resource Manipulation - {resource_type}",
                description=f"Resource URL may be manipulable: {match[:100]}",
                severity=Severity.MEDIUM if dangerous else Severity.LOW,
                cvss=5.0 if dangerous else 2.0,
                url=self.target,
                category='resource_manipulation',
                resource_type=resource_type,
                resource_url=match[:100],
                issues=issues,
                evidence=f"Issues: {', '.join(issues)}",
                solution=self._get_resource_solution(),
                references=[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client_Side_Testing/06-Testing_for_Client-side_Resource_Manipulation"
                ]
                )
                self.vulnerabilities.append(vuln)

    def _analyze_resource_url(self, url: str, resource_type: str) -> List[str]:
        """
        Analyse une URL de ressource
        """
        issues = []

        # URL relative
        if not url.startswith('http'):
            issues.append("Relative URL - may be manipulable")

        # URL avec paramètres
        if '?' in url:
            issues.append("URL contains parameters")

        # Domaine externe
        if url.startswith('http') and self.target not in url:
            if resource_type in ['script', 'iframe']:
                issues.append(f"External {resource_type} - potential risk")

        # Protocole non standard
        if url.startswith('javascript:'):
            issues.append("JavaScript protocol - dangerous")

        if url.startswith('data:'):
            issues.append("Data URL - may contain malicious content")

        return issues

    async def _test_path_manipulation(self):
        """
        Teste la manipulation des chemins
        """
        path_tests = [
        ('../', 'Path traversal'),
        ('//evil.com/', 'Protocol relative'),
        ('http://evil.com/', 'External domain'),
        ('javascript:alert(1)', 'JavaScript protocol'),
        ('data:text/html,<script>alert(1)</script>', 'Data URL')
        ]

        # Trouver les endpoints avec paramètres de chemin
        if '?' in self.target:
            base, query = self.target.split('?', 1)
            params = query.split('&')

            for param in params:
                if '=' in param:
                    name, value = param.split('=', 1)
                    for test_path, desc in path_tests:
                        test_url = f"{base}?{name}={urllib.parse.quote(test_path)}"

                        try:
                            response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                            if status != 404:
                                vuln = Vulnerability(
                                id=f"{self.wstg_id}-PATH-{len(self.vulnerabilities)+1}",
                                name="Path Manipulation",
                                description=f"Parameter '{name}' accepts path manipulation: {desc}",
                                severity=Severity.MEDIUM,
                                cvss=5.0,
                                url=test_url,
                                category='resource_manipulation',
                                parameter=name,
                                test=test_path,
                                evidence=f"Test returned status {status}",
                                solution="Validate and sanitize resource paths",
                                references=[]
                                )
                                self.vulnerabilities.append(vuln)

                        except Exception as e:
                            continue

    async def _attempt_malicious_load(self, vuln: Vulnerability) -> bool:
        """
        Tente de charger une ressource malveillante
        """
        if 'resource_url' in vuln.__dict__:
            # Tenter de remplacer par une URL malveillante
            test_url = vuln.resource_url.replace(vuln.resource_url, 'http://evil.com/malicious.js')

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)
                return status == 200
            except:
                pass

        return False

    def _get_resource_solution(self) -> str:
        """
        Retourne la solution pour les manipulations de ressources
        """
        return """
        Pour sécuriser les ressources côté client:

        1. Intégrité des sous-ressources (SRI):
        - Utiliser l'attribut integrity pour les scripts et styles
        - Vérifier les hash avant exécution

        2. Content Security Policy:
        - Restreindre les sources de scripts
        - Utiliser 'nonce' ou 'hash' pour les scripts inline

        3. Validation des chemins:
        - Utiliser des chemins absolus
        - Éviter les chemins relatifs pour les ressources sensibles

        4. Liste blanche des domaines:
        - N'autoriser que des domaines de confiance
        - Valider les URLs côté serveur

        5. Encodage:
        - Échapper les caractères spéciaux dans les URLs
        - Valider les paramètres de chemin
        """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle - Resource Manipulation",
        'steps': [
        f"1. Inspectez la page: {self.target}",
        "2. Identifiez les ressources chargées (scripts, images, iframes)",
        "3. Essayez de modifier les URLs dans les outils développeur",
        "4. Testez avec des chemins comme ../, //evil.com/",
        "5. Vérifiez si des ressources externes sont chargées"
        ],
        'tools': f"""
        # Lister les ressources
        curl {self.target} | grep -E 'src=|href='

        # Tester un paramètre de chemin
        curl "{self.target}?path=../etc/passwd"

        # Vérifier SRI
        curl {self.target} | grep -i integrity
        """
        }
