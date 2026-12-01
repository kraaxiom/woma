# core/takeover_scanner.py
"""
WOMA — Détection de prise de contrôle de sous-domaine (phase 4, étape 1).

Pour chaque sous-domaine fourni, résout le CNAME et détecte :
- un CNAME pointant vers un service connu dont la ressource n'est PAS réclamée
  (empreinte de « page d'erreur service » renvoyée) → prise de contrôle possible ;
- un CNAME « orphelin » (cible qui ne résout plus, NXDOMAIN) vers un service
  connu → prise de contrôle très probable.

Lecture seule, non intrusif. Résolution DNS via DNSUtils ; requêtes HTTP via le
client sécurisé de WOMA (Tor si actif). On ne réclame jamais la ressource : on
se contente de détecter et de signaler.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient
from utils.dns_utils import DNSUtils

_FP_PATH = Path(__file__).parent.parent / "data" / "signatures" / "takeover_fingerprints.json"


class TakeoverScanner:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)
        self.dns = DNSUtils(config)
        self._services = self._load()

    @staticmethod
    def _load() -> List[Dict]:
        try:
            return json.loads(_FP_PATH.read_text(encoding='utf-8')).get('services', [])
        except Exception:
            return []

    def _match_service(self, cname: str) -> Optional[Dict]:
        low = (cname or '').lower()
        for svc in self._services:
            if any(frag.lower() in low for frag in svc.get('cname', [])):
                return svc
        return None

    async def scan(self, subdomains: List[str]) -> Dict:
        """Analyse une liste de sous-domaines (hôtes sans schéma)."""
        try:
            vulns: List[Vulnerability] = []
            checked = 0
            dangling = []

            for sub in subdomains:
                host = sub.strip().lower()
                if not host or '://' in host:
                    from urllib.parse import urlparse
                    host = urlparse(sub if '://' in sub else 'http://' + sub).netloc.split(':')[0]
                if not host:
                    continue
                checked += 1

                cname = await self.dns.resolve_cname(host)
                if not cname:
                    continue
                cname = str(cname).rstrip('.')
                svc = self._match_service(cname)
                if not svc:
                    continue

                # La cible du CNAME résout-elle encore ? (NXDOMAIN = orphelin fort)
                target_a = await self.dns.resolve_a(cname)
                orphan = len(target_a) == 0

                # Récupérer la réponse HTTP pour chercher l'empreinte « non réclamé »
                fingerprint_found = False
                evidence_txt = ""
                for scheme in ('https://', 'http://'):
                    try:
                        body, status, _ = await self.http.get(scheme + host)
                        for fp in svc.get('fingerprint', []):
                            if fp.lower() in (body or '').lower():
                                fingerprint_found = True
                                evidence_txt = f"Empreinte « {fp[:60]} » trouvée (statut {status})."
                                break
                        if fingerprint_found:
                            break
                    except Exception:
                        continue

                if fingerprint_found or orphan:
                    sev = Severity.HIGH if fingerprint_found else Severity.MEDIUM
                    conf = 0.9 if fingerprint_found else 0.6
                    dangling.append(host)
                    vulns.append(Vulnerability(
                        id=f"TAKEOVER-{host}",
                        name=f"Prise de contrôle de sous-domaine possible ({svc['service']})",
                        description=f"Le sous-domaine {host} pointe (CNAME) vers {svc['service']} "
                                    f"({cname}) sur une ressource non réclamée : un tiers pourrait "
                                    "revendiquer cette ressource et héberger du contenu sous ce domaine.",
                        severity=sev, cvss=8.1 if fingerprint_found else 6.5,
                        url=host, category='subdomain_takeover', confidence=conf,
                        evidence=(evidence_txt or f"CNAME orphelin vers {cname} (ne résout plus).")
                                 + f" CNAME = {cname}.",
                        solution=f"Supprimer l'enregistrement CNAME orphelin, ou (re)créer la "
                                 f"ressource chez {svc['service']}.",
                        references=["https://github.com/EdOverflow/can-i-take-over-xyz"],
                    ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'checked': checked,
                'vulnerable': len(vulns),
                'hosts': dangling,
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()
