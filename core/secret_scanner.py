# core/secret_scanner.py
"""
WOMA — Recherche de secrets exposés côté client (phase 3, étape 3 du cahier).

Télécharge les bundles JavaScript et le HTML d'une page, puis recherche des
secrets exposés : clés d'API connues (AWS, Google, Stripe, Slack, GitHub…),
clés privées, et motifs génériques (affectation d'une longue valeur à une
variable « secret/token/apikey »), filtrés par un seuil d'entropie pour limiter
les faux positifs. Repère aussi les endpoints internes laissés dans le code.

Lecture seule ; trafic via le client HTTP de WOMA (Tor si actif). Les valeurs
détectées sont **masquées** dans les preuves (jamais divulguées en entier).
"""

import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import urljoin

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

_MAX_SCRIPTS = 15
_MAX_BYTES = 512 * 1024

# Secrets à préfixe connu : très haute confiance (peu de faux positifs).
_KNOWN = [
    ('AWS Access Key', re.compile(r'\b(AKIA[0-9A-Z]{16})\b'), 'high'),
    ('Google API Key', re.compile(r'\b(AIza[0-9A-Za-z_\-]{35})\b'), 'high'),
    ('Slack Token', re.compile(r'\b(xox[baprs]-[0-9A-Za-z\-]{10,48})\b'), 'high'),
    ('Stripe Secret Key', re.compile(r'\b(sk_live_[0-9A-Za-z]{16,})\b'), 'critical'),
    ('Stripe Publishable Key', re.compile(r'\b(pk_live_[0-9A-Za-z]{16,})\b'), 'low'),
    ('GitHub Token', re.compile(r'\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36})\b'), 'high'),
    ('GitHub Fine-grained Token', re.compile(r'\b(github_pat_[0-9A-Za-z_]{22,})\b'), 'high'),
    ('Clé privée', re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----'), 'critical'),
    ('Google OAuth Client Secret', re.compile(r'\b(GOCSPX-[0-9A-Za-z_\-]{20,})\b'), 'high'),
    ('JSON Web Token', re.compile(r'\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b'), 'medium'),
]

# Motif générique : secretName = "longue_valeur"
_GENERIC = re.compile(
    r'(?i)(api[_\-]?key|secret|token|passwd|password|auth[_\-]?token|'
    r'access[_\-]?token|client[_\-]?secret|private[_\-]?key)'
    r'["\']?\s*[:=]\s*["\']([^"\']{16,120})["\']')

# Endpoints internes laissés dans le code livré.
_INTERNAL = re.compile(
    r'https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|'
    r'172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[A-Za-z0-9.\-]+\.(?:local|internal|intranet|test|dev|staging))'
    r'(?::\d+)?[^\s"\'<>]*', re.IGNORECASE)


def _entropy(s: str) -> float:
    """Entropie de Shannon (bits par caractère)."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mask(secret: str) -> str:
    """Masque une valeur : garde quelques caractères de contexte."""
    s = secret.strip()
    if len(s) <= 10:
        return s[:2] + '…'
    return f"{s[:4]}…{s[-2:]} ({len(s)} car.)"


class SecretScanner:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    async def scan(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            html, status, _ = await self.http.get(url)
            if status >= 400 or not html:
                return {'error': f"Page inaccessible (statut {status}).", 'url': url}

            corpus: List[Tuple[str, str]] = [(url, html[:_MAX_BYTES])]
            srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
            fetched = 0
            for src in srcs:
                if fetched >= _MAX_SCRIPTS:
                    break
                full = urljoin(url, src)
                try:
                    body, st, _ = await self.http.get(full)
                    fetched += 1
                    if st < 400 and body:
                        corpus.append((full, body[:_MAX_BYTES]))
                except Exception:
                    continue

            vulns: List[Vulnerability] = []
            seen = set()           # anti-doublon (type, valeur masquée)
            internal_hits = set()

            for src_url, text in corpus:
                # 1) Secrets à préfixe connu
                for label, rx, sev in _KNOWN:
                    for m in rx.finditer(text):
                        val = m.group(1) if m.groups() else m.group(0)
                        key = (label, _mask(val))
                        if key in seen:
                            continue
                        seen.add(key)
                        vulns.append(Vulnerability(
                            id=f"SECRET-{label.replace(' ', '-').upper()}",
                            name=f"Secret exposé côté client : {label}",
                            description=f"Un secret de type « {label} » est présent dans le "
                                        "code livré au navigateur.",
                            severity=_sev(sev), cvss=_cvss(sev), url=src_url,
                            category='exposed_secret', confidence=0.9,
                            evidence=f"{label} : {_mask(val)}",
                            solution="Retirer ce secret du code client ; le révoquer et le "
                                     "régénérer ; passer par un backend pour les appels sensibles.",
                        ))

                # 2) Motif générique + entropie (anti-faux-positifs)
                for m in _GENERIC.finditer(text):
                    name_part, val = m.group(1), m.group(2)
                    # Filtres : entropie suffisante, pas une valeur manifestement inoffensive
                    if _entropy(val) < 3.5:
                        continue
                    if re.fullmatch(r'[\d.\-_/]+', val):     # purement numérique/chemin
                        continue
                    if val.lower() in ('your_api_key', 'changeme', 'xxxxxxxxxxxx',
                                       'null', 'undefined', 'example', 'placeholder'):
                        continue
                    key = ('generic:' + name_part.lower(), _mask(val))
                    if key in seen:
                        continue
                    seen.add(key)
                    vulns.append(Vulnerability(
                        id="SECRET-GENERIC",
                        name="Secret potentiel exposé côté client",
                        description=f"Une valeur de forte entropie est affectée à « {name_part} » "
                                    "dans le code client : secret probable à vérifier.",
                        severity=Severity.MEDIUM, cvss=5.3, url=src_url,
                        category='exposed_secret_generic', confidence=0.55,
                        evidence=f"{name_part} = {_mask(val)} (entropie {_entropy(val):.1f} bits/car.)",
                        solution="Vérifier s'il s'agit d'un vrai secret ; si oui, le retirer, le "
                                 "révoquer et le déplacer côté serveur.",
                    ))

                # 3) Endpoints internes
                for m in _INTERNAL.finditer(text):
                    internal_hits.add(m.group(0)[:100])

            if internal_hits:
                vulns.append(Vulnerability(
                    id="FRONT-INTERNAL-ENDPOINT",
                    name="Endpoints internes exposés dans le code client",
                    description="Des URL internes (localhost, IP privées, domaines .local/dev/"
                                "staging) sont présentes dans le code livré : fuite d'information "
                                "sur l'architecture.",
                    severity=Severity.LOW, cvss=3.1, url=url,
                    category='internal_endpoint', confidence=0.6,
                    evidence="Exemples : " + " | ".join(list(internal_hits)[:4]),
                    solution="Retirer les références aux environnements internes du code de production.",
                ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'url': url,
                'scripts_fetched': fetched,
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()


def _sev(s: str) -> Severity:
    return {'low': Severity.LOW, 'medium': Severity.MEDIUM, 'high': Severity.HIGH,
            'critical': Severity.CRITICAL}.get(s, Severity.MEDIUM)


def _cvss(s: str) -> float:
    return {'low': 3.1, 'medium': 5.3, 'high': 7.5, 'critical': 9.1}.get(s, 5.0)
