# core/cors_cloud_audit.py
"""
WOMA — Audit CORS et exposition cloud (phase 4, étape 2).

Teste, de façon **non intrusive** (lecture seule), les mauvaises configurations
CORS (Cross-Origin Resource Sharing) les plus dangereuses et détecte une
exposition de stockage cloud (listing de bucket ouvert).

CORS testé :
- origine arbitraire reflétée dans Access-Control-Allow-Origin (ACAO) ;
- ACAO reflété + Access-Control-Allow-Credentials: true (le plus grave) ;
- `Origin: null` accepté ;
- ACAO = '*' avec credentials (configuration invalide mais révélatrice) ;
- confiance renforcée en comparant plusieurs origines de test.

Trafic via le client sécurisé de WOMA (Tor si actif).
"""

from typing import Dict, List
from urllib.parse import urlparse

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient


class CorsCloudAuditor:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    @staticmethod
    def _acao(headers: Dict) -> str:
        for k, v in (headers or {}).items():
            if k.lower() == 'access-control-allow-origin':
                return v
        return ''

    @staticmethod
    def _acac(headers: Dict) -> bool:
        for k, v in (headers or {}).items():
            if k.lower() == 'access-control-allow-credentials':
                return str(v).strip().lower() == 'true'
        return False

    async def audit(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            parsed = urlparse(url)
            target_host = parsed.netloc

            vulns: List[Vulnerability] = []
            tests = {}

            # Origines de test (toutes sous notre contrôle fictif, jamais la cible)
            evil = "https://woma-audit-origin.example"
            null_origin = "null"
            # Variante « préfixe/suffixe » pour repérer une validation regex faible
            prefix_trick = f"https://{target_host}.woma-audit-origin.example"

            async def probe(origin):
                try:
                    _, status, headers = await self.http.get(url, headers={'Origin': origin})
                    return status, self._acao(headers), self._acac(headers)
                except Exception:
                    return None, '', False

            st_evil, acao_evil, acac_evil = await probe(evil)
            st_null, acao_null, acac_null = await probe(null_origin)
            st_pfx, acao_pfx, acac_pfx = await probe(prefix_trick)
            tests = {
                'evil': {'acao': acao_evil, 'acac': acac_evil},
                'null': {'acao': acao_null, 'acac': acac_null},
                'prefix': {'acao': acao_pfx, 'acac': acac_pfx},
            }

            reflected = (acao_evil == evil)
            reflected_prefix = (acao_pfx == prefix_trick)

            if reflected and acac_evil:
                vulns.append(Vulnerability(
                    id="CORS-REFLECT-CREDS",
                    name="CORS : origine arbitraire reflétée AVEC credentials",
                    description="Le serveur reflète n'importe quelle origine dans "
                                "Access-Control-Allow-Origin et autorise les credentials : "
                                "un site tiers peut lire les réponses authentifiées de la victime.",
                    severity=Severity.HIGH, cvss=8.1, url=url,
                    category='cors_misconfig', confidence=0.9,
                    evidence=f"Origin: {evil} → ACAO: {acao_evil}, ACAC: true.",
                    solution="N'autoriser qu'une liste blanche d'origines de confiance ; ne jamais "
                             "refléter l'origine reçue quand les credentials sont autorisés.",
                    references=["https://portswigger.net/web-security/cors"],
                ))
            elif reflected:
                vulns.append(Vulnerability(
                    id="CORS-REFLECT",
                    name="CORS : origine arbitraire reflétée (sans credentials)",
                    description="Le serveur reflète n'importe quelle origine dans ACAO. "
                                "Sans credentials l'impact est moindre, mais la configuration "
                                "est à corriger (données exposées aux sites tiers).",
                    severity=Severity.MEDIUM, cvss=5.3, url=url,
                    category='cors_misconfig', confidence=0.85,
                    evidence=f"Origin: {evil} → ACAO: {acao_evil}.",
                    solution="Restreindre ACAO à une liste blanche d'origines de confiance.",
                ))

            if reflected_prefix and not reflected:
                vulns.append(Vulnerability(
                    id="CORS-WEAK-REGEX",
                    name="CORS : validation d'origine faible (préfixe/suffixe)",
                    description="Le serveur accepte une origine construite à partir du domaine "
                                "cible (ex. cible.attaquant.com) : la validation d'origine semble "
                                "basée sur une sous-chaîne, contournable par un attaquant.",
                    severity=Severity.HIGH if acac_pfx else Severity.MEDIUM,
                    cvss=7.4 if acac_pfx else 5.3, url=url,
                    category='cors_misconfig', confidence=0.8,
                    evidence=f"Origin: {prefix_trick} → ACAO: {acao_pfx}"
                             + (", ACAC: true" if acac_pfx else ""),
                    solution="Comparer l'origine à une liste blanche EXACTE (pas de startswith/"
                             "endswith/regex permissive).",
                ))

            if acao_null == 'null':
                vulns.append(Vulnerability(
                    id="CORS-NULL-ORIGIN",
                    name="CORS : origine « null » acceptée",
                    description="Le serveur autorise l'origine « null » : elle est atteignable "
                                "depuis des iframes sandbox / documents locaux, ce qui ouvre un "
                                "vecteur d'exploitation.",
                    severity=Severity.HIGH if acac_null else Severity.MEDIUM,
                    cvss=7.4 if acac_null else 5.3, url=url,
                    category='cors_misconfig', confidence=0.85,
                    evidence=f"Origin: null → ACAO: null" + (", ACAC: true" if acac_null else ""),
                    solution="Ne jamais autoriser l'origine « null ».",
                ))

            if acao_evil == '*' and acac_evil:
                vulns.append(Vulnerability(
                    id="CORS-WILDCARD-CREDS",
                    name="CORS : ACAO '*' avec credentials (configuration invalide)",
                    description="ACAO vaut '*' tout en autorisant les credentials. Les navigateurs "
                                "refusent cette combinaison, mais elle révèle une configuration CORS "
                                "mal maîtrisée, souvent accompagnée d'autres failles.",
                    severity=Severity.LOW, cvss=3.7, url=url,
                    category='cors_misconfig', confidence=0.6,
                    evidence="ACAO: * et ACAC: true.",
                    solution="Définir une politique CORS explicite et cohérente.",
                ))

            # Exposition cloud légère : listing de bucket ouvert
            try:
                body, status, _ = await self.http.get(url)
                markers = ('<ListBucketResult', '<?xml', 'ListBucketResult', '<Contents>')
                if status == 200 and ('ListBucketResult' in (body or '')):
                    vulns.append(Vulnerability(
                        id="CLOUD-OPEN-BUCKET",
                        name="Stockage cloud : listing de bucket ouvert",
                        description="La réponse ressemble à un listing de bucket de stockage "
                                    "accessible publiquement (contenu énumérable).",
                        severity=Severity.MEDIUM, cvss=5.3, url=url,
                        category='cloud_exposure', confidence=0.7,
                        evidence="Réponse contenant ListBucketResult (listing XML).",
                        solution="Restreindre l'accès au bucket (politique privée, pas de listing public).",
                    ))
            except Exception:
                pass

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'url': url,
                'tests': tests,
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()
