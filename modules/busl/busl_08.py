# modules/busl/busl_08.py
"""
WSTG-BUSL-08: Test Upload of Unexpected File Types
OWASP Web Security Testing Guide v4.2
"""

import re
from typing import List, Dict
from modules.base import BaseModule, Vulnerability, Severity
from core.exceptions import ModuleExecutionError


class WSTG_BUSL_08(BaseModule):
    """
    Teste l'upload de fichiers de types non attendus.
    Verifie si l'application accepte des extensions dangereuses.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Unexpected File Types Upload"
        self.wstg_id = "WSTG-BUSL-08"
        self.description = "Test for upload of unexpected/dangerous file types"

        self.dangerous_types = [
            ('php', 'text/php', b'<?php echo "WOMA_TEST"; ?>'),
            ('php5', 'text/php', b'<?php echo "WOMA_TEST"; ?>'),
            ('phtml', 'text/php', b'<?php echo "WOMA_TEST"; ?>'),
            ('asp', 'text/asp', b'<% Response.Write("WOMA_TEST") %>'),
            ('aspx', 'text/aspx', b'<% Response.Write("WOMA_TEST") %>'),
            ('jsp', 'text/jsp', b'<%= "WOMA_TEST" %>'),
            ('js', 'application/javascript', b'alert("WOMA_TEST")'),
            ('html', 'text/html', b'<script>alert("WOMA_TEST")</script>'),
            ('svg', 'image/svg+xml', b'<svg><script>alert("WOMA_TEST")</script></svg>'),
            ('xml', 'application/xml', b'<?xml version="1.0"?><!DOCTYPE test [<!ENTITY x SYSTEM "file:///etc/passwd">]><test>&x;</test>'),
        ]

    async def scan(self) -> List[Vulnerability]:
        self.logger.info(f"[BUSL-08] Scan upload types inattendus sur {self.target}")
        try:
            upload_endpoints = await self._find_upload_endpoints()

            if not upload_endpoints:
                # Pas d'upload trouve, marquer comme INFO
                vuln = Vulnerability(
                    id=f"{self.wstg_id}-001",
                    name="Upload Endpoint Not Found",
                    description="Aucun endpoint d'upload detecte - verification manuelle requise",
                    severity=Severity.INFO,
                    cvss=0.0,
                    url=self.target,
                    evidence="Aucun formulaire d'upload detecte automatiquement",
                    solution="Verifier manuellement tous les points d'upload",
                    type='info',
                    manual_check={
                        'commands': [
                            f"# Chercher les formulaires d'upload dans la page",
                            f"curl {self.target} | grep -i 'type=.file'",
                            f"# Tester l'upload avec curl",
                            f"curl -F 'file=@shell.php' {self.target}/upload",
                        ],
                        'steps': [
                            "1. Identifier tous les points d'upload dans l'application",
                            "2. Tenter d'uploader un fichier .php",
                            "3. Tenter d'uploader avec une double extension: image.php.jpg",
                            "4. Tenter d'uploader un fichier SVG avec script",
                            "5. Verifier si le fichier est accessible apres upload",
                        ]
                    }
                )
                self.add_vulnerability(vuln)

            for endpoint in upload_endpoints:
                await self._test_upload_endpoint(endpoint)

            return self.results
        except Exception as e:
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        return self.results

    async def _find_upload_endpoints(self) -> List[Dict]:
        endpoints = []
        try:
            response, status, headers = await self.http.get(self.target)
            # Chercher les formulaires avec type="file"
            forms = re.findall(r'<form[^>]*>(.*?)</form>', response, re.DOTALL | re.IGNORECASE)
            for form in forms:
                if 'type="file"' in form.lower() or "type='file'" in form.lower():
                    action = re.search(r'action=["\']([^"\']+)["\']', form, re.IGNORECASE)
                    method = re.search(r'method=["\']([^"\']+)["\']', form, re.IGNORECASE)
                    file_inputs = re.findall(r'name=["\']([^"\']+)["\']', form)
                    endpoints.append({
                        'url': action.group(1) if action else self.target,
                        'method': method.group(1).upper() if method else 'POST',
                        'field': file_inputs[0] if file_inputs else 'file'
                    })
        except Exception:
            pass
        return endpoints

    async def _test_upload_endpoint(self, endpoint: Dict):
        for ext, mime, content in self.dangerous_types[:3]:
            try:
                import aiohttp
                data = aiohttp.FormData()
                data.add_field(
                    endpoint['field'],
                    content,
                    filename=f'test.{ext}',
                    content_type=mime
                )
                response, status, headers = await self.http.post(endpoint['url'], data=data)
                if status in [200, 201] and 'error' not in response.lower():
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-{len(self.results)+1}",
                        name=f"Upload de fichier .{ext} accepte",
                        description=f"L'application accepte les fichiers .{ext} potentiellement dangereux",
                        severity=Severity.CRITICAL if ext in ['php', 'asp', 'jsp'] else Severity.HIGH,
                        cvss=9.5 if ext in ['php', 'asp', 'jsp'] else 7.5,
                        url=endpoint['url'],
                        evidence=f"Upload accepte avec HTTP {status}",
                        solution="Valider l'extension et le type MIME cote serveur. Utiliser une whitelist.",
                        type='file_upload',
                        manual_check={
                            'commands': [
                                f"curl -F '{endpoint['field']}=@shell.{ext};type={mime}' {endpoint['url']}",
                                f"# Avec double extension: curl -F '{endpoint['field']}=@shell.{ext}.jpg;type=image/jpeg' {endpoint['url']}",
                                f"# Avec null byte: curl -F '{endpoint['field']}=@shell.php%00.jpg' {endpoint['url']}",
                            ],
                            'steps': [
                                f"1. Uploader un fichier .{ext} contenant: {content.decode()[:50]}",
                                "2. Verifier si le fichier est accessible",
                                "3. Si accessible, executer du code via l'URL du fichier",
                                "4. Tester aussi: .htaccess, .php5, .phtml, .phar",
                            ]
                        }
                    )
                    self.add_vulnerability(vuln)
                    break
            except Exception:
                pass
