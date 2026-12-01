# modules/inpv/inpv_03.py
"""
WSTG-INPV-03: Testing for DOM-based Cross Site Scripting
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
from urllib.parse import urljoin, urlparse, parse_qs
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INPV_03(BaseModule):
    """
    Module de test pour les XSS basés sur le DOM
    Détecte les vulnérabilités dans le code JavaScript côté client
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "DOM-based Cross Site Scripting"
        self.wstg_id = "WSTG-INPV-03"
        self.description = "Test for DOM-based XSS where the vulnerability exists in client-side code"

        # Payloads
        self.payloads = load_payloads('xss_dom.txt')

        # Sources JavaScript (endroits où l'entrée utilisateur entre)
        self.dom_sources = [
        'document.URL',
        'document.documentURI',
        'document.URLUnencoded',
        'document.baseURI',
        'location',
        'location.href',
        'location.search',
        'location.hash',
        'location.pathname',
        'document.referrer',
        'window.name',
        'document.cookie',
        'history.pushState',
        'history.replaceState',
        'localStorage',
        'sessionStorage',
        'postMessage'
        ]

        # Sinks dangereux (endroits où l'entrée est exécutée)
        self.dom_sinks = [
        'document.write',
        'document.writeln',
        'innerHTML',
        'outerHTML',
        'insertAdjacentHTML',
        'eval',
        'setTimeout',
        'setInterval',
        'Function',
        'execScript',
        'crypto.generateCRMFRequest',
        'ScriptElement.src',
        'ScriptElement.text',
        'ScriptElement.textContent',
        'ScriptElement.innerText',
        'anchor.href',
        'iframe.src',
        'embed.src',
        'object.data',
        'link.href',
        'base.href'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse du JavaScript pour trouver les sources/sinks
        """
        self.logger.info(f" Scan DOM XSS sur {self.target}")

        try:
            # 1. Récupérer toutes les pages
            pages = await self._crawl_site()
            self.logger.info(f" {len(pages)} pages trouvées")

            # 2. Analyser le JavaScript de chaque page
            for page in pages:
                await self._analyze_page_dom(page)

            # 3. Tester les sinks identifiés
            await self._test_dom_sinks()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirmation avec payloads réels
        """
        self.logger.info(f" Exploitation DOM XSS sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Construire une URL avec le payload
            test_url = self._build_dom_payload_url(vuln)

            try:
                response, status, headers = await self.http.get(test_url)

                # Vérifier si le payload s'exécute (via un indicateur)
                if self._check_payload_execution(response, vuln):
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 8.7
                    vuln.payload_url = test_url
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

            except Exception as e:
                self.logger.debug(f"Erreur lors du test: {e}")

                return confirmed

    async def _analyze_page_dom(self, url: str):
        """
        Analyse une page pour trouver les vulnérabilités DOM
        """
        try:
            response, status, headers = await self.http.get(url)

            # Extraire tout le JavaScript
            js_code = self._extract_javascript(response)

            if not js_code:
                return

                # Analyser le code JavaScript
                for source in self.dom_sources:
                    for sink in self.dom_sinks:
                        # Chercher des patterns comme: document.location.hash -> innerHTML
                        pattern = rf'{source}.*?{sink}'
                        matches = re.findall(pattern, js_code, re.IGNORECASE)

                        for match in matches[:5]: # Limiter
                            vuln = Vulnerability(
                            id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                            name="DOM-based XSS",
                            description=f"Data flows from {source} to dangerous sink {sink}",
                            severity=Severity.HIGH,
                            cvss=7.5,
                            url=url,
                            dom_source=source,
                            dom_sink=sink,
                            evidence=match[:200],
                            solution=self._get_solution(),
                            references=[
                            "https://owasp.org/www-community/attacks/DOM_Based_XSS",
                            "https://portswigger.net/web-security/dom-based"
                            ]
                            )
                            self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur d'analyse DOM pour {url}: {e}")

    async def _test_dom_sinks(self):
        """
        Teste les sinks identifiés avec des payloads
        """
        for vuln in self.vulnerabilities:
            # Tester avec différents payloads
            for payload in self.payloads[:5]:
                test_url = self._build_test_url(vuln.url, payload)

                try:
                    response, status, headers = await self.http.get(test_url)

                    # Vérifier si le payload apparaît dans le DOM
                    if payload in response and not self._is_sanitized(payload, response):
                        vuln.test_payload = payload
                        vuln.test_url = test_url
                        break

                except Exception as e:
                    continue

    def _extract_javascript(self, html: str) -> str:
        """
        Extrait tout le code JavaScript d'une page HTML
        """
        js_code = []

        # Scripts inline
        inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.DOTALL | re.IGNORECASE)
        js_code.extend(inline_scripts)

        # Événements inline
        events = re.findall(r'on\w+\s*=\s*["\'](.*?)["\']', html, re.IGNORECASE)
        js_code.extend(events)

        # URLs JavaScript
        js_urls = re.findall(r'javascript:(.*?)["\']', html, re.IGNORECASE)
        js_code.extend(js_urls)

        return '\n'.join(js_code)

    def _build_dom_payload_url(self, vuln: Vulnerability) -> str:
        """
        Construit une URL avec payload pour tester DOM XSS
        """
        payloads = [
        '#<script>alert("DOMXSS")</script>',
        '?q=<script>alert("DOMXSS")</script>',
        '#/path/<script>alert(1)</script>',
        '?<img src=x onerror=alert(1)>'
        ]

        base_url = vuln.url.split('#')[0].split('?')[0]
        return base_url + payloads[0]

    def _check_payload_execution(self, response: str, vuln: Vulnerability) -> bool:
        """
        Vérifie si le payload s'est exécuté
        """
        indicators = [
        'alert("DOMXSS")',
        'alert(1)',
        'DOMXSS_CONFIRMED'
        ]

        return any(indicator in response for indicator in indicators)

    def _build_test_url(self, base_url: str, payload: str) -> str:
        """
        Construit une URL de test
        """
        import urllib.parse
        return f"{base_url}?test={urllib.parse.quote(payload)}"

    def _is_sanitized(self, payload: str, response: str) -> bool:
        """
        Vérifie si le payload a été échappé
        """
        encoded = payload.replace('<', '&lt;').replace('>', '&gt;')
        return encoded in response

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle DOM XSS sur {vuln.url}",
        'steps': [
        f"1. Ouvrez {vuln.url} dans Chrome/Firefox",
        "2. Ouvrez les outils développeur (F12) → Console",
        "3. Dans la console, exécutez: alert(document.location.hash)",
        "4. Modifiez l'URL en ajoutant: #<script>alert(1)</script>",
        "5. Si une alerte apparaît, la vulnérabilité est confirmée",
        "6. Vérifiez aussi avec: ?q=<img src=x onerror=alert(1)>"
        ],
        'browser_console': """
        // Tester les sources potentielles
        console.log(document.location.hash);
        console.log(document.location.search);
        console.log(document.referrer);

        // Tester les sinks
        document.write('<div>' + document.location.hash + '</div>');
        element.innerHTML = document.location.hash;
        eval(document.location.hash.substring(1));
        """,
        'risk': "Un attaquant peut exécuter du JavaScript arbitraire sans que le serveur ne le voit",
        'impact': "Vol de cookies, redirections, keylogging, attaques de la chaîne de confiance"
        }

    def _get_solution(self) -> str:
        """
        Retourne la solution pour corriger la vulnérabilité
        """
        return """
        Pour corriger les DOM XSS:

        1. Éviter les sinks dangereux:
        - Utiliser textContent au lieu de innerHTML
        - Utiliser createElement() et appendChild()
        - Éviter eval(), setTimeout() avec chaînes

        2. Validation côté client:
        - Échapper les données avant insertion dans le DOM
        - Utiliser des bibliothèques comme DOMPurify
        - Valider les entrées avec des listes blanches

        3. Content Security Policy (CSP):
        - Interdire les scripts inline
        - Restreindre les sources de scripts
        - Utiliser nonce ou hash pour les scripts légitimes

        4. Encodage contextuel:
        - HTML: encoder < > & " '
        - JavaScript: utiliser JSON.stringify()
        - URL: encodeURIComponent()

        5. Framework sécurisés:
        - React: {data} échappe automatiquement
        - Angular: [innerHTML] nécessite bypass sécurité
        - Vue: v-text au lieu de v-html

        6. Tests:
        - Scanner automatique de DOM XSS
        - Revue manuelle du code JavaScript
        """

    async def _crawl_site(self, max_pages: int = 5) -> List[str]:
        """Explore le site pour trouver les pages avec JS"""
        import asyncio
        pages = [self.target]
        visited = set()

        while pages and len(visited) < max_pages:
            url = pages.pop(0)
            if url in visited:
                continue
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(url), timeout=5)
                visited.add(url)
                links = re.findall(r'href=["\'](.*?)["\']', response, re.IGNORECASE)
                for link in links:
                    if link.startswith('/') or link.startswith(self.target):
                        full_url = urljoin(self.target, link)
                        if full_url not in visited and full_url not in pages:
                            pages.append(full_url)
            except Exception:
                continue

        return list(visited)