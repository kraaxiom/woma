# modules/busl/busl_09.py
"""
WSTG-BUSL-09: Test Upload of Malicious Files
OWASP Web Security Testing Guide v4.2
"""

import re
from typing import List, Dict
from urllib.parse import urljoin
from modules.base import BaseModule, Vulnerability, Severity
from core.exceptions import ModuleExecutionError


BYPASS_TECHNIQUES = [
    # (filename, mime_type)  -- content loaded from config/payloads/
    ('shell.php.jpg', 'image/jpeg'),
    ('shell.php', 'image/jpeg'),
    ('shell.PHP', 'text/php'),
    ('shell.phtml', 'text/html'),
    ('xss.svg', 'image/svg+xml'),
    ('xss.html', 'text/html'),
    ('polyglot.jpg', 'image/gif'),
]


def _get_content(filename: str) -> bytes:
    """Retourne le contenu de test selon le type de fichier."""
    if filename.endswith('.svg'):
        return b'<svg xmlns="http://www.w3.org/2000/svg"><title>WOMA_PROBE</title></svg>'
    if filename.endswith('.html'):
        return b'<html><title>WOMA_PROBE</title></html>'
    if filename.endswith('.gif') or 'gif' in filename:
        return b'GIF89a WOMA_PROBE'
    # Sonde generique pour les tests de serveur
    return b'WOMA_PROBE_FILE'


class WSTG_BUSL_09(BaseModule):
    """
    Teste l upload de fichiers malveillants (webshells, SVG XSS).
    Teste les techniques de contournement des filtres d upload.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Malicious File Upload"
        self.wstg_id = "WSTG-BUSL-09"
        self.description = "Test upload of malicious files including webshells and bypass techniques"

    async def scan(self) -> List[Vulnerability]:
        self.logger.info(f"[BUSL-09] Scan upload malveillant sur {self.target}")
        try:
            upload_endpoints = await self._find_upload_endpoints()

            if not upload_endpoints:
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-INFO",
                    name="Test Upload Malveillant - Verification Manuelle",
                    description="Aucun formulaire d upload detecte. Verification manuelle requise.",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=self.target,
                    type='info',
                    manual_check={
                        'commands': [
                            "curl -F 'file=@shell.php.jpg;type=image/jpeg' TARGET_URL/upload",
                            "curl -F 'file=@xss.svg;type=image/svg+xml' TARGET_URL/upload",
                            "curl TARGET_URL/uploads/shell.php.jpg?cmd=id",
                        ],
                        'steps': [
                            "1. Identifier les endpoints d upload (formulaires, API, AJAX)",
                            "2. Tester double extension: shell.php.jpg",
                            "3. Tester spoofing MIME type (PHP avec image/jpeg)",
                            "4. Tester variation de casse: shell.PHP",
                            "5. Tester SVG avec JavaScript embarque",
                            "6. Apres upload, localiser l URL et executer ?cmd=id",
                        ]
                    }
                )
                self.add_vulnerability(vuln)
                return self.results

            for endpoint in upload_endpoints:
                await self._test_bypass_techniques(endpoint)

            return self.results
        except Exception as e:
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        confirmed = []
        for vuln in self.results:
            if vuln.type == 'malicious_upload' and vuln.url_found:
                try:
                    response, status, headers = await self.http.get(vuln.url_found)
                    if status == 200 and len(response) > 0:
                        vuln.confirmed = True
                        vuln.severity = Severity.CRITICAL
                        vuln.cvss = 10.0
                        vuln.evidence = f"Fichier accessible: HTTP {status}, taille: {len(response)}"
                        confirmed.append(vuln)
                except Exception:
                    pass
        return confirmed

    async def _find_upload_endpoints(self) -> List[Dict]:
        endpoints = []
        try:
            response, status, headers = await self.http.get(self.target)
            forms = re.findall(r'<form[^>]*>(.*?)</form>', response, re.DOTALL | re.IGNORECASE)
            for form in forms:
                if 'type="file"' in form.lower() or "type='file'" in form.lower():
                    action = re.search(r'action=["\']([^"\']+)["\']', form, re.IGNORECASE)
                    method = re.search(r'method=["\']([^"\']+)["\']', form, re.IGNORECASE)
                    file_inputs = re.findall(r'name=["\']([^"\']+)["\']', form)
                    url = action.group(1) if action else self.target
                    if not url.startswith('http'):
                        url = urljoin(self.target, url)
                    endpoints.append({
                        'url': url,
                        'method': method.group(1).upper() if method else 'POST',
                        'field': file_inputs[0] if file_inputs else 'file'
                    })
        except Exception:
            pass
        return endpoints

    async def _test_bypass_techniques(self, endpoint: Dict):
        for filename, mime in BYPASS_TECHNIQUES:
            try:
                content = _get_content(filename)
                import aiohttp
                data = aiohttp.FormData()
                data.add_field(endpoint['field'], content, filename=filename, content_type=mime)
                response, status, headers = await self.http.post(endpoint['url'], data=data)

                if status in [200, 201] and 'error' not in response.lower():
                    upload_url = self._extract_upload_url(response, filename)
                    is_code = any(ext in filename.lower() for ext in ['php', 'phtml', 'phar'])
                    severity = Severity.CRITICAL if is_code else Severity.HIGH
                    cvss = 10.0 if is_code else 8.0

                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-{len(self.results)+1}",
                        name=f"Upload malveillant accepte: {filename}",
                        description=f"La technique '{filename}' a contourne le filtre d upload",
                        severity=severity,
                        cvss=cvss,
                        url=endpoint['url'],
                        payload=filename,
                        evidence=f"HTTP {status} - Upload accepte: {filename}",
                        solution="Valider extension + MIME + contenu. Stocker hors du webroot.",
                        type='malicious_upload',
                        url_found=upload_url,
                        manual_check={
                            'commands': [
                                f"curl -F '{endpoint['field']}=@{filename};type={mime}' {endpoint['url']}",
                                f"curl '{upload_url}?cmd=id'" if upload_url else "# Localiser manuellement l URL",
                            ],
                            'steps': [
                                f"1. Uploader: {filename} avec Content-Type: {mime}",
                                "2. Localiser l URL du fichier uploade dans la reponse",
                                "3. Acceder au fichier et executer: ?cmd=id",
                                "4. Si RCE confirme: ?cmd=cat+/etc/passwd",
                            ]
                        }
                    )
                    self.add_vulnerability(vuln)
            except Exception:
                pass

    def _extract_upload_url(self, response: str, filename: str) -> str:
        base = filename.split('.')[0]
        patterns = [
            r'"url"\s*:\s*"([^"]+)"',
            r'"path"\s*:\s*"([^"]+)"',
            r'"file"\s*:\s*"([^"]+)"',
            r'href=["\']([^"\']*' + re.escape(base) + r'[^"\']*)["\']',
        ]
        for pattern in patterns:
            match = re.search(pattern, response, re.IGNORECASE)
            if match:
                url = match.group(1)
                if not url.startswith('http'):
                    url = urljoin(self.target, url)
                return url
        return ""
