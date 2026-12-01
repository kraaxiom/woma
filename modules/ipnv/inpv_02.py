# modules/inpv/inpv_02.py
"""
WSTG-INPV-02: Testing for Stored Cross Site Scripting
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import asyncio
import re
from typing import List, Dict, Optional
from urllib.parse import urljoin
from datetime import datetime
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INPV_02(BaseModule):
    """
    Module de test pour les XSS stockés (persistants)
    Détecte les endroits où l'application stocke des données utilisateur
    et les réaffiche sans échappement
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Stored Cross Site Scripting"
        self.wstg_id = "WSTG-INPV-02"
        self.description = "Test for stored XSS vulnerabilities where malicious input is saved and later displayed to users"

        # Payloads
        self.payloads = {
        'detection': load_payloads('xss_stored_detection.txt'),
        'confirmation': load_payloads('xss_stored_confirmation.txt'),
        'unique': self._generate_unique_payloads()
        }

        # Points de stockage identifiés
        self.storage_points = []
        self.tested_payloads = {}

    def _generate_unique_payloads(self) -> List[Dict]:
        """Génère des payloads uniques pour éviter les faux positifs"""
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
        unique_id = hashlib.md5(timestamp.encode()).hexdigest()[:8]

        return [
        {
        'name': f'woma_test_{unique_id}_1',
        'payload': f'<div id="woma_{unique_id}_1">XSS_TEST</div>'
        },
        {
        'name': f'woma_test_{unique_id}_2',
        'payload': f'<script>window.woma_{unique_id}_2 = true;</script>'
        },
        {
        'name': f'woma_test_{unique_id}_3',
        'payload': f'<img src="x" onerror="window.woma_{unique_id}_3 = true">'
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Identifie les points de stockage potentiels
        """
        self.logger.info(f" Scan XSS stocké sur {self.target}")

        try:
            # 1. Identifier tous les points d'entrée qui stockent des données
            self.storage_points = await self._identify_storage_points()
            self.logger.info(f" {len(self.storage_points)} points de stockage potentiels")

            # 2. Tester chaque point avec des payloads uniques
            for point in self.storage_points:
                await self._test_storage_point(point)

            # 3. Vérifier si les payloads apparaissent ailleurs
            await self._check_payload_reflection()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirme les XSS stockés avec des payloads alert()
        """
        self.logger.info(f" Exploitation XSS stocké sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Réinjecter avec un payload de confirmation
            point = vuln.storage_point
            payload = self._get_confirmation_payload(vuln)

            try:
                # Injecter le payload
                await self._inject_payload(point, payload)

                # Attendre que le payload soit traité
                await asyncio.sleep(2)

                # Vérifier sur différentes pages
                for test_url in self._get_test_urls():
                    response, status, headers = await self.http.get(test_url)

                    if self._is_payload_executed(response, payload):
                        vuln.confirmed = True
                        vuln.severity = Severity.CRITICAL
                        vuln.cvss = 9.0
                        vuln.payload = payload
                        vuln.evidence = self._extract_evidence(response, payload)
                        vuln.manual_check = self._get_manual_verification(vuln)
                        confirmed.append(vuln)
                        break

            except Exception as e:
                self.logger.debug(f"Erreur lors de l'exploitation: {e}")

        return confirmed

    async def _identify_storage_points(self) -> List[Dict]:
        """
        Identifie tous les points où l'utilisateur peut stocker des données
        """
        storage_points = []

        # 1. Formulaires (commentaires, posts, profils)
        forms = await self._crawl_forms()
        for form in forms:
            if self._is_storage_form(form):
                storage_points.append({
                'type': 'form',
                'url': form['action'],
                'method': form['method'],
                'fields': form['fields'],
                'context': 'comment'
                })

        # 2. Upload de fichiers
        uploads = await self._find_upload_points()
        storage_points.extend(uploads)

        # 3. Paramètres d'URL (profil, settings)
        params = await self._find_profile_parameters()
        storage_points.extend(params)

        return storage_points

    async def _test_storage_point(self, point: Dict):
        """
        Teste un point de stockage avec des payloads uniques
        """
        for test in self.payloads['unique']:
            payload = test['payload']
            payload_name = test['name']

            # Injecter le payload
            success = await self._inject_payload(point, payload)

            if success:
                # Enregistrer pour vérification ultérieure
                self.tested_payloads[payload_name] = {
                'point': point,
                'payload': payload,
                'timestamp': datetime.now()
                }

    async def _check_payload_reflection(self) -> List[Vulnerability]:
        """
        Vérifie si les payloads injectés apparaissent sur d'autres pages
        """
        # Explorer le site pour trouver où les payloads sont réfléchis
        pages_to_check = await self._crawl_site()

        for page in pages_to_check:
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(page), timeout=5)

                for payload_name, data in self.tested_payloads.items():
                    if payload_name in response:
                        # Vulnérabilité trouvée !
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                        name="Stored Cross Site Scripting",
                        description=f"Payload '{payload_name}' injected in {data['point']['type']} appears on {page}",
                        severity=Severity.CRITICAL,
                        cvss=8.5,
                        url=page,
                        storage_point=data['point'],
                        payload=data['payload'],
                        evidence=response[:500],
                        solution=self._get_solution(),
                        references=[
                        "https://owasp.org/www-community/attacks/xss/",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
                        ]
                        )
                        self.vulnerabilities.append(vuln)
                        self.logger.warning(f" [!] XSS stocké détecté: {payload_name} sur {page}")

            except Exception as e:
                self.logger.debug(f"Erreur lors du check de {page}: {e}")

    async def _inject_payload(self, point: Dict, payload: str) -> bool:
        """
        Injecte un payload dans un point de stockage
        """
        try:
            if point['type'] == 'form':
                data = {}
                for field in point['fields']:
                    if field.get('type') in ['text', 'textarea', 'input']:
                        data[field['name']] = payload
                    else:
                        data[field['name']] = field.get('value', '')

                if point['method'].upper() == 'POST':
                    response, status, headers = await self.http.post(
                        point['url'], data=data)
                else:
                    response, status, headers = await self.http.get(
                        point['url'], params=data)

                return status in [200, 201, 302]

        except Exception as e:
            self.logger.debug(f"Erreur d'injection: {e}")

        return False

    def _is_storage_form(self, form: Dict) -> bool:
        """
        Détermine si un formulaire stocke des données
        """
        storage_indicators = [
        'comment', 'post', 'message', 'profile', 'setting',
        'update', 'save', 'store', 'create', 'edit', 'feedback'
        ]

        url_lower = form['action'].lower()
        for indicator in storage_indicators:
            if indicator in url_lower:
                return True

        return False

    async def _crawl_forms(self) -> List[Dict]:
        """
        Extrait tous les formulaires du site
        """
        forms = []
        pages = await self._crawl_site()

        async def get_forms(page):
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(page), timeout=5)
                page_forms = self._extract_forms(response, page)
                forms.extend(page_forms)
            except Exception:
                pass

        await asyncio.gather(*[get_forms(p) for p in pages], return_exceptions=True)

        return forms

    def _extract_forms(self, html: str, base_url: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
        import re
        forms = []

        form_pattern = r'<form.*?</form>'
        input_pattern = r'<input.*?>'

        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            # Méthode
            method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.IGNORECASE)
            method = method_match.group(1) if method_match else 'GET'

            # Action
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action = action_match.group(1) if action_match else base_url

            # Résoudre l'URL
            if not action.startswith('http'):
                action = urljoin(base_url, action)

            # Champs
            fields = []
            for input_html in re.findall(input_pattern, form_html, re.IGNORECASE):
                name_match = re.search(r'name=["\'](.*?)["\']', input_html, re.IGNORECASE)
                type_match = re.search(r'type=["\'](.*?)["\']', input_html, re.IGNORECASE)
                value_match = re.search(r'value=["\'](.*?)["\']', input_html, re.IGNORECASE)

                if name_match:
                    fields.append({
                    'name': name_match.group(1),
                    'type': type_match.group(1) if type_match else 'text',
                    'value': value_match.group(1) if value_match else ''
                    })

            forms.append({
            'action': action,
            'method': method,
            'fields': fields,
            'html': form_html[:200]
            })

        return forms

    async def _find_upload_points(self) -> List[Dict]:
        """
        Trouve les points d'upload de fichiers
        """
        upload_points = []

        pages = await self._crawl_site()

        for page in pages:
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(page), timeout=5)
                if 'multipart/form-data' in response:
                    upload_points.append({
                    'type': 'upload',
                    'url': page,
                    'context': 'file_upload'
                    })

            except:
                continue

        return upload_points

    async def _find_profile_parameters(self) -> List[Dict]:
        """
        Trouve les paramètres d'URL qui modifient le profil
        """
        profile_points = []

        profile_patterns = ['profile', 'user', 'account', 'settings']

        for pattern in profile_patterns:
            test_url = urljoin(self.target, f"/{pattern}")
            try:
                response, status, headers = await self.http.get(test_url)
                if status == 200:
                    profile_points.append({
                    'type': 'url_parameter',
                    'url': test_url,
                    'context': 'profile'
                    })
            except:
                continue

        return profile_points

    async def _crawl_site(self, max_pages: int = 5) -> List[str]:
        """
        Explore le site pour trouver toutes les pages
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
                import asyncio
                response, status, headers = await asyncio.wait_for(
                    self.http.get(url), timeout=5)
                visited.add(url)

                links = re.findall(r'href=["\'](.*?)["\']', response, re.IGNORECASE)
                for link in links:
                    if link.startswith('/') or link.startswith(self.target):
                        full_url = urljoin(self.target, link)
                        if full_url not in visited and full_url not in pages:
                            pages.append(full_url)

            except:
                continue

        return list(visited)

    def _get_confirmation_payload(self, vuln: Vulnerability) -> str:
        """
        Retourne un payload de confirmation adapté
        """
        return '<script>alert("STORED_XSS_CONFIRMED")</script>'

    def _is_payload_executed(self, response: str, payload: str) -> bool:
        """
        Vérifie si le payload est exécutable
        """
        clean_payload = payload.replace('<script>', '').replace('</script>', '')
        return clean_payload in response or payload in response

    def _get_test_urls(self) -> List[str]:
        """
        Retourne les URLs à tester pour la réflexion
        """
        return [
        self.target,
        urljoin(self.target, '/'),
        urljoin(self.target, '/index.html'),
        urljoin(self.target, '/home'),
        urljoin(self.target, '/dashboard'),
        urljoin(self.target, '/profile'),
        urljoin(self.target, '/admin')
        ]

    def _extract_evidence(self, response: str, payload: str) -> str:
        """
        Extrait une preuve de la vulnérabilité
        """
        index = response.find(payload)
        if index != -1:
            start = max(0, index - 100)
            end = min(len(response), index + len(payload) + 100)
            return response[start:end]

        return response[:300] + "..."

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        point = vuln.storage_point

        return {
        'title': f"Vérification manuelle XSS stocké sur {point['url']}",
        'steps': [
        f"1. Accédez à {point['url']}",
        f"2. Dans le formulaire, injectez: <script>alert('STOCKED_XSS')</script>",
        "3. Soumettez le formulaire",
        "4. Naviguez vers différentes pages du site",
        "5. Si l'alerte apparaît sur d'autres pages, le XSS est stocké",
        "6. Vérifiez également avec: <img src=x onerror=alert(1)>"
        ],
        'browser_test': f"Ouvrez les outils développeur (F12) et surveillez les alertes",
        'risk': "Un attaquant peut injecter du code malveillant qui affecte tous les visiteurs",
        'impact': "Vol de cookies, redirections, defacement, keylogging"
        }

    def _get_solution(self) -> str:
        """
        Retourne la solution pour corriger la vulnérabilité
        """
        return """
Pour corriger les XSS stockés:

1. Échappement des sorties:
        - HTML: convertir < > & " ' en entités HTML
        - JavaScript: utiliser textContent plutôt que innerHTML
        - URLs: encoder avec encodeURI/encodeURIComponent

2. Validation des entrées:
        - Liste blanche des caractères autorisés
        - Rejeter les données contenant des balises HTML

3. Content Security Policy (CSP):
        - Restreindre les sources de scripts
        - Interdire les scripts inline

4. Encodage contextuel:
        - Utiliser des bibliothèques comme OWASP Java Encoder
        - Framework templates (Jinja2, Twig) avec auto-escape

5. Tests:
        - Vérifier tous les points de stockage
        - Tester avec différents payloads
        - Scanner régulièrement avec des outils automatisés
        """