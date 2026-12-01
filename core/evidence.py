# core/evidence.py
"""
WOMA — Qualité des preuves (phase 5, étape 2 du cahier « amelioration »).

Génère pour une requête d'audit :
- une commande `curl` **rejouable** (correctement échappée) ;
- une entrée HAR 1.2 (paire requête/réponse) exploitable dans n'importe quel
  outil (navigateur, Burp, Postman…).

`capture()` effectue réellement la requête via le client sécurisé de WOMA (donc
Tor si actif) et renvoie la preuve complète. `build_curl()` est pur (hors ligne).
Les valeurs d'en-têtes sensibles (Cookie, Authorization) peuvent être masquées.
"""

import json
import shlex
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from core.secure_http_client import SecureHTTPClient

_SENSITIVE_HEADERS = {'cookie', 'authorization', 'x-api-key', 'x-auth-token'}


def _mask_header_value(name: str, value: str, mask: bool) -> str:
    if mask and name.lower() in _SENSITIVE_HEADERS and value:
        return '<REDACTED>'
    return value


def build_curl(method: str, url: str, headers: Optional[Dict] = None,
               body: Optional[str] = None, mask: bool = True) -> str:
    """Construit une commande curl rejouable (valeurs sensibles masquées par défaut)."""
    parts = ['curl', '-i', '-X', method.upper()]
    for k, v in (headers or {}).items():
        val = _mask_header_value(str(k), str(v), mask)
        parts += ['-H', shlex.quote(f"{k}: {val}")]
    if body:
        parts += ['--data', shlex.quote(body if len(body) <= 2000 else body[:2000] + '…')]
    parts.append(shlex.quote(url))
    return ' '.join(parts)


def _har_headers(headers: Dict, mask: bool) -> List[Dict]:
    return [{'name': str(k), 'value': _mask_header_value(str(k), str(v), mask)}
            for k, v in (headers or {}).items()]


def build_har_entry(method: str, url: str, req_headers: Dict, status: int,
                    resp_headers: Dict, resp_body: str, body: Optional[str] = None,
                    mask: bool = True, started: Optional[str] = None) -> Dict:
    """Construit une entrée HAR 1.2 complète (requête + réponse)."""
    return {
        'startedDateTime': started or datetime.now().astimezone().isoformat(),
        'time': 0,
        'request': {
            'method': method.upper(), 'url': url, 'httpVersion': 'HTTP/1.1',
            'headers': _har_headers(req_headers, mask), 'queryString': [], 'cookies': [],
            'headersSize': -1, 'bodySize': len(body or ''),
            **({'postData': {'mimeType': (req_headers or {}).get('Content-Type', 'text/plain'),
                             'text': body}} if body else {}),
        },
        'response': {
            'status': status, 'statusText': '', 'httpVersion': 'HTTP/1.1',
            'headers': _har_headers(resp_headers, mask), 'cookies': [],
            'content': {'size': len(resp_body or ''),
                        'mimeType': (resp_headers or {}).get('Content-Type', 'text/plain'),
                        # On tronque le corps pour garder la preuve légère.
                        'text': (resp_body or '')[:8192]},
            'redirectURL': (resp_headers or {}).get('Location', ''),
            'headersSize': -1, 'bodySize': len(resp_body or ''),
        },
        'cache': {}, 'timings': {'send': 0, 'wait': 0, 'receive': 0},
    }


def wrap_har(entries: List[Dict]) -> Dict:
    """Enveloppe des entrées dans un document HAR 1.2 complet."""
    return {'log': {'version': '1.2',
                    'creator': {'name': 'WOMA', 'version': '1.0'},
                    'entries': entries}}


class EvidenceCollector:
    """Capture une preuve requête/réponse réelle via le client sécurisé."""

    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    async def capture(self, method: str, url: str, headers: Optional[Dict] = None,
                      body: Optional[str] = None, mask: bool = True) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                return {'error': 'url http(s) valide requise.'}
            kwargs = {}
            if headers:
                kwargs['headers'] = dict(headers)
            if body is not None:
                kwargs['data'] = body
            started = datetime.now().astimezone().isoformat()
            resp_body, status, resp_headers = await self.http.request(method.upper(), url, **kwargs)
            req_headers = dict(headers or {})
            entry = build_har_entry(method, url, req_headers, status, resp_headers,
                                    resp_body, body=body, mask=mask, started=started)
            return {
                'status': status,
                'curl': build_curl(method, url, req_headers, body, mask=mask),
                'har': wrap_har([entry]),
            }
        finally:
            await self.http.close()


def evidence_for_finding(finding: Dict, mask: bool = True) -> Optional[Dict]:
    """Preuve rejouable (curl) pour un finding qui porte assez de métadonnées.
    Ne déclenche aucune requête — purement hors ligne."""
    url = finding.get('url')
    if not url or not str(url).lower().startswith(('http://', 'https://')):
        return None
    method = (finding.get('method') or 'GET').upper()
    headers = finding.get('request_headers') or {}
    body = finding.get('request_body')
    return {'curl': build_curl(method, url, headers, body, mask=mask)}
