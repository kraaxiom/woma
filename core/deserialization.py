# core/deserialization.py
"""
WOMA — Détection de surface de désérialisation non sécurisée.

Recherche, **sans aucune exploitation** (lecture seule), des données sérialisées
exposées (cookies, corps de réponse, champs cachés) qui, si elles sont
désérialisées sans contrôle côté serveur, peuvent mener à une exécution de code.

Détection par **signatures** de formats connus :
- Java (magic `ac ed 00 05`, base64 `rO0AB`) ;
- PHP (`O:<n>:"..."`, `a:<n>:{`) ;
- .NET ViewState (`__VIEWSTATE`, base64 `/wE`) ;
- Python pickle (opcode `\x80`, base64 `gAS`/`gA`) ;
- Ruby Marshal (magic `\x04\x08`, base64 `BAh`) ;
- node-serialize (`_$$ND_FUNC$$_`).

L'exploitation (forge d'une charge) n'est volontairement PAS automatisée :
c'est destructif et dépend du contexte. WOMA signale la SURFACE à vérifier.
"""

import base64
import re
from typing import Dict, List

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

# Signatures texte (dans le corps ou les champs)
_TEXT_SIGS = [
    ('Java (base64)', re.compile(r'rO0AB[A-Za-z0-9+/=]{8,}')),
    ('PHP sérialisé', re.compile(r'[OCaobds]:\d+:(?:"[^"]*")?[:{]')),
    ('.NET ViewState', re.compile(r'__VIEWSTATE')),
    ('node-serialize', re.compile(r'_\$\$ND_FUNC\$\$_')),
    ('Python pickle (base64)', re.compile(r'\bgAS[A-Za-z0-9+/=]{8,}')),
    ('Ruby Marshal (base64)', re.compile(r'\bBAh[A-Za-z0-9+/=]{6,}')),
]

# Signatures binaires (après décodage base64 d'un cookie/valeur)
_BIN_MAGIC = [
    ('Java', b'\xac\xed\x00'),
    ('Ruby Marshal', b'\x04\x08'),
    ('Python pickle', b'\x80\x04'),
    ('Python pickle', b'\x80\x05'),
]


class DeserializationScanner:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    @staticmethod
    def _decode_b64(value: str) -> bytes:
        v = value.strip().strip('"')
        # Beaucoup de cookies URL-encodent le base64
        v = v.replace('%3D', '=').replace('%2B', '+').replace('%2F', '/')
        try:
            pad = '=' * (-len(v) % 4)
            return base64.b64decode(v + pad, validate=False)
        except Exception:
            return b''

    async def scan(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            vulns: List[Vulnerability] = []
            found = {}   # type de base (java/php/…) -> (label, où)

            def _base(label):
                return label.split()[0].lower().lstrip('.')

            body, status, headers = await self.http.get(url)
            hay = body or ''

            # 1) Signatures texte dans le corps
            for label, rx in _TEXT_SIGS:
                if rx.search(hay):
                    found.setdefault(_base(label), (label, 'corps de la réponse'))

            # 2) Cookies (Set-Cookie) : valeur brute + décodée
            set_cookies = []
            for k, v in (headers or {}).items():
                if k.lower() == 'set-cookie':
                    set_cookies.append(v)
            for raw in set_cookies:
                cookie_val = raw.split(';', 1)[0]
                name_val = cookie_val.split('=', 1)
                val = name_val[1] if len(name_val) == 2 else cookie_val
                for label, rx in _TEXT_SIGS:
                    if rx.search(val):
                        found.setdefault(_base(label), (label, f"cookie {name_val[0]}"))
                decoded = self._decode_b64(val)
                if decoded:
                    for label, magic in _BIN_MAGIC:
                        if decoded.startswith(magic):
                            found.setdefault(_base(label), (label, f"cookie {name_val[0]} (décodé)"))

            for label, where in found.values():
                vulns.append(Vulnerability(
                    id=f"DESER-{label.split()[0].upper()}",
                    name=f"Surface de désérialisation exposée : {label}",
                    description=f"Des données sérialisées ({label}) sont exposées dans « {where} ». "
                                "Si le serveur les désérialise sans contrôle, cela peut mener à une "
                                "exécution de code à distance. À vérifier manuellement (non exploité ici).",
                    severity=Severity.MEDIUM, cvss=6.5, url=url,
                    category='insecure_deserialization', confidence=0.6,
                    evidence=f"Signature « {label} » détectée dans {where}.",
                    solution="Ne jamais désérialiser des données non fiables ; utiliser des formats "
                             "de données (JSON) sans types ; signer/chiffrer les cookies de session ; "
                             "pour .NET, activer la protection MAC du ViewState.",
                    references=["https://owasp.org/www-project-top-ten/2017/A8_2017-Insecure_Deserialization"],
                ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {'url': url, 'vulnerabilities': vulns, 'summary': summary}
        finally:
            await self.http.close()
