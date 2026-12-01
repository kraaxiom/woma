# core/idor_scanner.py
"""
Détection d'IDOR / BOLA (OWASP API1:2023 — Broken Object Level Authorization).

Une faille IDOR laisse un utilisateur authentifié accéder aux objets d'un AUTRE
utilisateur en changeant simplement un identifiant dans l'URL (ex.
/api/users/2/profile alors qu'on est l'utilisateur 1).

Audit AUTORISÉ uniquement : nécessite une session d'audit active (kra auth) et
l'identifiant de l'objet qui appartient à l'auditeur, plus un ou des
identifiants d'objets d'autres comptes À TESTER (fournis par l'auditeur, qui
sait ce qu'il a le droit de vérifier). Requêtes en LECTURE SEULE (GET).

FIABILITÉ (peu de faux positifs) — une faille n'est signalée que si TOUTES les
conditions sont réunies :
  1. la référence (mon propre objet) répond bien en 2xx avec la session
     (preuve que la session marche et de la forme d'une réponse « normale ») ;
  2. l'objet d'un AUTRE compte répond aussi en 2xx avec ma session ;
  3. cette réponse ne ressemble pas à une erreur / page de connexion ;
  4. elle est DIFFÉRENTE de mon propre objet (donc ce sont bien les données
     d'autrui, pas les miennes renvoyées quel que soit l'id) ;
  5. sans session, l'accès est refusé (401/403) OU renvoie autre chose —
     sinon l'objet est simplement public (autre problème, signalé séparément).
"""

import json
from typing import Dict, List, Optional
from urllib.parse import urlparse

from core.secure_http_client import SecureHTTPClient
from modules.base import Vulnerability, Severity
from utils.logger import get_logger

logger = get_logger()

# Marqueurs typiques d'une réponse « ce n'est pas un objet valide »
_ERROR_MARKERS = ('not found', 'introuvable', 'forbidden', 'interdit', 'unauthorized',
                  'unauthenticated', 'non autorisé', 'access denied', 'error', 'erreur',
                  'login', 'se connecter', 'sign in', 'connexion requise')


def _looks_like_error(status: int, body: str) -> bool:
    if status >= 400:
        return True
    low = body.strip().lower()
    if not low:
        return True
    # Court ET contenant un marqueur d'erreur
    if len(low) < 400 and any(m in low for m in _ERROR_MARKERS):
        return True
    return False


def _similar(a: str, b: str) -> bool:
    """Deux corps quasi identiques (même objet renvoyé quel que soit l'id)."""
    a, b = a.strip(), b.strip()
    if a == b:
        return True
    if not a or not b:
        return False
    # Longueurs très proches + fort recouvrement de caractères → considéré identique
    if abs(len(a) - len(b)) <= max(5, 0.02 * len(a)):
        common = sum(1 for x, y in zip(a, b) if x == y)
        if common / max(len(a), len(b)) > 0.95:
            return True
    return False


class IDORScanner:
    """Teste l'accès inter-comptes à des objets identifiés dans l'URL."""

    def __init__(self, config: Dict):
        self.config = config

    def _client(self, with_session: bool) -> SecureHTTPClient:
        if with_session:
            return SecureHTTPClient(self.config)
        cfg = dict(self.config)
        cfg['scan_auth'] = {'enabled': False}
        return SecureHTTPClient(cfg)

    async def scan(self, url_template: str, own_id: str,
                   other_ids: List[str]) -> Dict:
        """url_template : URL contenant le jeton « {id} » (ex. .../users/{id}/profile).
        own_id : identifiant de MON objet. other_ids : objets d'autres comptes à tester.
        Retourne { 'vulnerabilities': [...], 'tested': n, 'baseline_ok': bool, 'notes': [...] }."""
        notes: List[str] = []
        vulns = []
        if '{id}' not in url_template:
            return {'error': "L'URL doit contenir le jeton {id} (ex. /api/users/{id}/profile)."}
        if not self.config.get('scan_auth', {}).get('enabled'):
            return {'error': "Aucune session d'audit active. Utilisez d'abord « kra auth »."}

        host = SecureHTTPClient._host_only(urlparse(url_template).netloc)
        auth = self._client(True)
        anon = self._client(False)
        try:
            # 1) Référence : mon propre objet, avec ma session
            own_url = url_template.replace('{id}', str(own_id))
            own_body, own_status, _ = await auth.get(own_url)
            baseline_ok = (200 <= own_status < 300) and not _looks_like_error(own_status, own_body)
            if not baseline_ok:
                notes.append(f"Référence indisponible ({own_status}) : session invalide ou "
                             f"id propre incorrect. Impossible de conclure sans faux positif.")
                return {'vulnerabilities': [], 'tested': 0, 'baseline_ok': False, 'notes': notes}

            # 2) Objets d'autres comptes
            tested = 0
            for oid in other_ids:
                if str(oid) == str(own_id):
                    continue
                tested += 1
                other_url = url_template.replace('{id}', str(oid))
                a_body, a_status, _ = await auth.get(other_url)           # avec ma session
                n_body, n_status, _ = await anon.get(other_url)           # sans session

                # Accès refusé avec ma session → endpoint sûr, aucun signalement
                if a_status in (401, 403) or _looks_like_error(a_status, a_body):
                    continue
                # Même réponse que mon propre objet → l'id est ignoré, pas une faille d'accès
                if _similar(a_body, own_body):
                    continue

                protected_without_session = (n_status in (401, 403)) or (not _similar(n_body, a_body))

                if protected_without_session:
                    # IDOR / BOLA confirmé : objet d'autrui accessible avec MA session
                    vulns.append(Vulnerability(
                        id=f"IDOR-{oid}",
                        name="IDOR / BOLA — accès aux objets d'un autre utilisateur",
                        description=(f"Avec la session de l'auditeur, l'objet d'un autre compte "
                                     f"(id={oid}) est accessible via {other_url}. Un utilisateur "
                                     f"peut lire les données d'autrui en changeant l'identifiant."),
                        severity=Severity.HIGH, cvss=8.1, url=other_url,
                        parameter='id', payload=str(oid), status_code=a_status,
                        evidence=(f"GET {other_url} → {a_status} avec session (données distinctes "
                                  f"des miennes) ; → {n_status} sans session."),
                        solution=("Vérifier côté serveur que l'objet demandé appartient bien à "
                                  "l'utilisateur authentifié (contrôle d'accès par objet)."),
                        category='idor', confidence=0.9, confirmed=True,
                        references=["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"]))
                else:
                    # Même contenu avec et sans session → objet PUBLIC (contrôle d'accès absent)
                    vulns.append(Vulnerability(
                        id=f"NOAUTH-{oid}",
                        name="Absence de contrôle d'accès — objet exposé sans authentification",
                        description=(f"L'objet (id={oid}) via {other_url} renvoie les mêmes données "
                                     f"avec ou sans session : il est accessible publiquement."),
                        severity=Severity.MEDIUM, cvss=6.5, url=other_url,
                        parameter='id', payload=str(oid), status_code=a_status,
                        evidence=f"GET {other_url} → {a_status} avec et sans session (contenu identique).",
                        solution="Exiger une authentification et un contrôle d'accès par objet.",
                        category='broken-access-control', confidence=0.75, confirmed=True,
                        references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"]))

            logger.info(f"IDOR sur {host} : {tested} id testés, {len(vulns)} faille(s) (lecture seule).")
            return {'vulnerabilities': vulns, 'tested': tested, 'baseline_ok': True, 'notes': notes}
        finally:
            await auth.close()
            await anon.close()
