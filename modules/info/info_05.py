# modules/info/info_05.py
"""
WSTG-INFO-05: Review Webpage Content for Information Leakage
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import base64
from typing import List, Dict, Optional
import urllib.parse
import json

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_05(BaseModule):
    """
    Module d'analyse du contenu des pages
    Recherche des fuites d'informations dans le HTML, JS, commentaires
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Review Webpage Content"
        self.wstg_id = "WSTG-INFO-05"
        self.description = "Review webpage content for information leakage"

        self.patterns = {
            'emails': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            'ips': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'api_keys': [
                r'api[_-]?key[\s]*[:=][\s]*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
                r'AIza[0-9A-Za-z\-_]{35}',
                r'sk_live_[0-9a-zA-Z]{24}',
                r'pk_live_[0-9a-zA-Z]{24}',
                r'[3-5][0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}',
            ],
            'passwords': [
                r'password[\s]*[:=][\s]*["\']?([^"\'\s]+)["\']?',
                r'passwd[\s]*[:=][\s]*["\']?([^"\'\s]+)["\']?',
                r'pwd[\s]*[:=][\s]*["\']?([^"\'\s]+)["\']?',
            ],
            'tokens': [
                r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
                r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}',
                r'session[_-]?id[\s]*[:=][\s]*["\']?([a-zA-Z0-9]{20,})["\']?',
            ],
            'comments': [
                r'<!--(.*?)-->',
                r'/\*(.*?)\*/',
                r'//(.*?)$',
            ],
            'paths': [
                r'/(etc|var|home|root|tmp)/[a-zA-Z0-9_\-/]+',
                r'[a-zA-Z]:\\(windows|program|users)[\\a-zA-Z0-9_\-]+',
            ],
            'internal_ips': [
                r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}',
                r'172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}',
                r'192\.168\.\d{1,3}\.\d{1,3}',
                r'127\.\d{1,3}\.\d{1,3}\.\d{1,3}',
            ],
            'base64': r'[A-Za-z0-9+/]{50,}=*',
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse du contenu des pages
        """
        self.logger.info(f" Scan Webpage Content sur {self.target}")

        try:
            pages = await self._crawl_site()
            self.logger.info(f" {len(pages)} pages trouvées")

            for page in pages:
                await self._analyze_page(page)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Validation des fuites trouvées
        """
        self.logger.info(f" Exploitation Webpage Content sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'api_key':
                valid = await self._test_api_key(vuln)
                if valid:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    confirmed.append(vuln)

        return confirmed

    async def _crawl_site(self, max_pages: int = 50) -> List[str]:
        """
        Explore le site pour trouver des pages
        """
        pages = [self.target]
        visited = set()

        while pages and len(visited) < max_pages:
            url = pages.pop(0)
            if url in visited:
                continue

            try:
                response, status, headers = await self.http.get(url)
                visited.add(url)

                links = re.findall(r'href=["\'](.*?)["\']', response, re.IGNORECASE)

                for link in links:
                    if link.startswith('http'):
                        full_url = link
                    elif link.startswith('/'):
                        full_url = urllib.parse.urljoin(self.target, link)
                    else:
                        continue

                    if full_url not in visited and full_url not in pages:
                        if self.target.split('//')[1].split('/')[0] in full_url:
                            pages.append(full_url)

            except Exception as e:
                continue

        return list(visited)

    async def _analyze_page(self, url: str):
        """
        Analyse une page pour les fuites d'information
        """
        try:
            response, status, headers = await self.http.get(url)

            for category, patterns in self.patterns.items():
                if category == 'comments':
                    await self._analyze_comments(response, url)
                else:
                    if isinstance(patterns, list):
                        for pattern in patterns:
                            matches = re.finditer(pattern, response, re.IGNORECASE | re.MULTILINE)
                            await self._process_matches(matches, category, url, response)
                    else:
                        matches = re.finditer(patterns, response, re.IGNORECASE | re.MULTILINE)
                        await self._process_matches(matches, category, url, response)

        except Exception as e:
            self.logger.debug(f"Erreur analyse {url}: {e}")

    async def _analyze_comments(self, content: str, url: str):
        """
        Analyse les commentaires HTML/JS
        """
        html_comments = re.findall(r'<!--(.*?)-->', content, re.DOTALL)
        for comment in html_comments:
            comment = comment.strip()
            if comment and len(comment) > 10:
                sensitive_keywords = ['todo', 'fixme', 'password', 'user', 'admin', 'key', 'secret']
                for keyword in sensitive_keywords:
                    if keyword in comment.lower():
                        vuln = Vulnerability(
                            id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                            name="Sensitive Information in HTML Comment",
                            description=f"Comment contains potentially sensitive keyword: {keyword}",
                            severity=Severity.LOW,
                            cvss=2.0,
                            url=url,
                            category='comment',
                            evidence=comment[:200],
                            solution="Supprimer les commentaires contenant des informations sensibles",
                            references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        js_comments = re.findall(r'//(.*?)$|/\*(.*?)\*/', content, re.MULTILINE | re.DOTALL)
        for comment in js_comments:
            comment = comment[0] or comment[1]
            if comment and len(comment.strip()) > 10:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                    name="JavaScript Comment Found",
                    description="JavaScript comment may contain information",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=url,
                    category='js_comment',
                    evidence=comment.strip()[:200],
                    solution="Minifier/obfusquer le JavaScript avant production",
                    references=[]
                )
                self.vulnerabilities.append(vuln)

    async def _process_matches(self, matches, category: str, url: str, content: str):
        """
        Traite les correspondances trouvées
        """
        severity_map = {
            'emails': Severity.LOW,
            'ips': Severity.LOW,
            'api_keys': Severity.CRITICAL,
            'passwords': Severity.CRITICAL,
            'tokens': Severity.HIGH,
            'internal_ips': Severity.MEDIUM,
            'base64': Severity.MEDIUM,
            'paths': Severity.LOW
        }

        cvss_map = {
            'emails': 2.0,
            'ips': 2.0,
            'api_keys': 9.0,
            'passwords': 9.5,
            'tokens': 7.5,
            'internal_ips': 4.0,
            'base64': 5.0,
            'paths': 3.0
        }

        for match in matches:
            matched_text = match.group(0)
            if len(matched_text) > 200:
                matched_text = matched_text[:200] + "..."

            if self._is_false_positive(matched_text, category):
                continue

            vuln = Vulnerability(
                id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                name=f"Sensitive Information Leakage - {category.upper()}",
                description=f"Potential {category} found in page content",
                severity=severity_map.get(category, Severity.MEDIUM),
                cvss=cvss_map.get(category, 5.0),
                url=url,
                category=category,
                evidence=matched_text,
                solution=self._get_solution(category),
                references=[]
            )
            self.vulnerabilities.append(vuln)

    def _is_false_positive(self, text: str, category: str) -> bool:
        """
        Vérifie si la correspondance est un faux positif
        """
        if category == 'emails':
            if 'example.com' in text or 'domain.com' in text:
                return True

        if category == 'ips':
            if '0.0.0.0' in text or '255.255.255.255' in text:
                return True

        return False

    async def _test_api_key(self, vuln: Vulnerability) -> bool:
        """
        Tente de valider une API key
        """
        import re
        key_match = re.search(r'([a-zA-Z0-9_\-]{20,})', vuln.evidence)
        if not key_match:
            return False

        api_key = key_match.group(1)

        test_urls = [
            f"https://maps.googleapis.com/maps/api/geocode/json?address=test&key={api_key}",
            f"https://api.github.com/user?access_token={api_key}",
        ]

        for test_url in test_urls:
            try:
                response, status, headers = await self.http.get(test_url)
                if status == 200 and not 'error' in response.lower():
                    return True
            except:
                continue

        return False

    def _get_solution(self, category: str) -> str:
        """
        Retourne la solution selon la catégorie
        """
        solutions = {
            'emails': """
        Protéger les adresses email:
        1. Utiliser des formulaires de contact plutôt que des emails en clair
        2. Obfusquer les emails avec du JavaScript
        3. Utiliser des images pour les emails
        4. Ne pas exposer les emails personnels
        """,
            'api_keys': """
        Sécuriser les clés API:
        1. Ne jamais inclure de clés API dans le code côté client
        2. Utiliser des variables d'environnement
        3. Restreindre les permissions des clés
        4. Rotater régulièrement les clés
        5. Utiliser des secrets managers
        """,
            'passwords': """
        NE JAMAIS inclure de mots de passe dans le code:
        1. Utiliser des variables d'environnement
        2. Utiliser des services de gestion de secrets (Vault, AWS Secrets Manager)
        3. Changer immédiatement les mots de passe exposés
        4. Audit de sécurité du code
        """,
            'tokens': """
        Protéger les tokens:
        1. Utiliser des tokens à courte durée de vie
        2. Stocker les tokens côté serveur uniquement
        3. Utiliser HTTPS exclusivement
        4. Invalider les tokens après utilisation
        """
        }

        return solutions.get(category, "Supprimer les informations sensibles du code source")

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                f"1. Ouvrez les outils développeur (F12)",
                f"2. Naviguez vers: {vuln.url}",
                "3. Inspectez le code source",
                "4. Recherchez les patterns sensibles",
                "5. Vérifiez si l'information est toujours valide"
            ],
            'evidence': vuln.evidence
        }
