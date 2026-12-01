# core/jwt_audit.py
"""
WOMA — Analyse de jetons JWT (phase 2, étape 4 du cahier « amelioration »).

Analyse **hors ligne** d'un JSON Web Token fourni par l'auditeur (aucune requête
réseau : l'anonymisation ne s'applique donc pas ici, c'est un calcul local).

Détecte :
- `alg: none` → signature non vérifiée (contournement d'authentification) ;
- secret HMAC faible (HS256/384/512) : test hors ligne borné contre une petite
  liste de secrets courants embarquée — si un secret valide la signature, il est
  trivial à deviner ;
- absence d'expiration (`exp`) → jeton valable indéfiniment ;
- jeton expiré (informatif) ;
- risque de confusion d'algorithme (RS256 → HS256) signalé si une clé publique
  est fournie et valide la signature en HMAC.

Dépendances : uniquement la bibliothèque standard (`hmac`, `hashlib`, `base64`,
`json`). Aucune nouvelle dépendance (pas de PyJWT), conformément au cahier.
"""

import base64
import hashlib
import hmac
import json
import time
from typing import Dict, List, Optional

from modules.base import Vulnerability, Severity

# Petite liste de secrets HMAC notoirement faibles (démonstration de devinabilité).
# Volontairement courte et bornée — ce n'est pas un cassage par force brute massif.
_WEAK_SECRETS = [
    'secret', 'secret123', 'password', 'changeme', 'admin', 'test', 'jwt',
    'jwtsecret', 'your-256-bit-secret', 'your_jwt_secret', 'supersecret',
    'key', 'private', 'token', 'mysecret', '123456', 'qwerty', 'default',
    's3cr3t', 'HS256', 'JWT_SECRET', 'secretkey', 'app_secret',
]

_HASHES = {'HS256': hashlib.sha256, 'HS384': hashlib.sha384, 'HS512': hashlib.sha512}


def _b64url_decode(seg: str) -> bytes:
    """Décode un segment base64url (avec rembourrage tolérant)."""
    seg = seg.strip()
    pad = '=' * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


class JWTAuditor:
    """Analyse un JWT sans aucun appel réseau."""

    def analyze(self, token: str, public_key: Optional[str] = None) -> Dict:
        token = (token or '').strip()
        # Tolère un éventuel préfixe « Bearer »
        if token.lower().startswith('bearer '):
            token = token[7:].strip()
        parts = token.split('.')
        if len(parts) != 3:
            return {'error': "Ce n'est pas un JWT valide (3 segments attendus "
                             "séparés par des points)."}

        try:
            header = json.loads(_b64url_decode(parts[0]))
            payload = json.loads(_b64url_decode(parts[1]))
        except Exception:
            return {'error': "En-tête ou charge utile illisible (base64url/JSON invalide)."}

        alg = str(header.get('alg', '')).strip()
        vulns: List[Vulnerability] = []

        # 1) alg = none
        if alg.lower() == 'none':
            vulns.append(Vulnerability(
                id="JWT-ALG-NONE", name="JWT avec algorithme « none »",
                description="L'en-tête déclare alg=none : la signature n'est pas "
                            "vérifiée, un jeton forgé serait accepté.",
                severity=Severity.CRITICAL, cvss=9.1, url='(jeton fourni)',
                category='jwt_alg_none', confidence=0.95,
                evidence=f"header.alg = {header.get('alg')!r}",
                solution="Rejeter alg=none côté serveur ; imposer un algorithme fort "
                         "et vérifier la signature.",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"],
            ))

        # 2) Secret HMAC faible (HS*)
        if alg.upper() in _HASHES:
            signing_input = (parts[0] + '.' + parts[1]).encode()
            try:
                expected_sig = _b64url_decode(parts[2])
            except Exception:
                expected_sig = b''
            digest = _HASHES[alg.upper()]
            found = None
            for secret in _WEAK_SECRETS:
                calc = hmac.new(secret.encode(), signing_input, digest).digest()
                if hmac.compare_digest(calc, expected_sig):
                    found = secret
                    break
            if found is not None:
                vulns.append(Vulnerability(
                    id="JWT-WEAK-SECRET", name="Secret HMAC faible/devinable (JWT)",
                    description="La signature est validée par un secret trivial : "
                                "un attaquant peut forger des jetons valides.",
                    severity=Severity.CRITICAL, cvss=9.1, url='(jeton fourni)',
                    category='jwt_weak_secret', confidence=0.95,
                    # On ne divulgue pas le secret en clair dans la preuve.
                    evidence="Un secret présent dans une liste courante valide la signature.",
                    solution="Utiliser un secret aléatoire d'au moins 256 bits, stocké "
                             "hors du code (variable d'environnement / gestionnaire de secrets).",
                ))

        # 3) Expiration
        now = int(time.time())
        if 'exp' not in payload:
            vulns.append(Vulnerability(
                id="JWT-NO-EXP", name="JWT sans expiration (exp absent)",
                description="Le jeton ne contient pas de date d'expiration : il reste "
                            "valable indéfiniment (vol de jeton durable).",
                severity=Severity.MEDIUM, cvss=5.3, url='(jeton fourni)',
                category='jwt_no_expiration', confidence=0.8,
                evidence="Aucune revendication 'exp' dans la charge utile.",
                solution="Ajouter une expiration courte (exp) et un mécanisme de "
                         "rafraîchissement/révocation.",
            ))
        else:
            try:
                if int(payload['exp']) < now:
                    vulns.append(Vulnerability(
                        id="JWT-EXPIRED", name="JWT expiré (informatif)",
                        description="Le jeton fourni est expiré (information de contexte, "
                                    "pas une faille en soi).",
                        severity=Severity.INFO, cvss=0.0, url='(jeton fourni)',
                        category='jwt_expired', confidence=0.9,
                        evidence=f"exp = {payload['exp']} < maintenant = {now}",
                        solution="(aucune action — contexte)",
                    ))
            except (ValueError, TypeError):
                pass

        # 4) Confusion d'algorithme RS256 → HS256 (seulement si clé publique fournie)
        if public_key and alg.upper().startswith('RS'):
            try:
                signing_input = (parts[0] + '.' + parts[1]).encode()
                expected_sig = _b64url_decode(parts[2])
                calc = hmac.new(public_key.encode(), signing_input, hashlib.sha256).digest()
                if hmac.compare_digest(calc, expected_sig):
                    vulns.append(Vulnerability(
                        id="JWT-ALG-CONFUSION", name="Confusion d'algorithme RS256→HS256",
                        description="La signature est valide en HMAC avec la clé publique "
                                    "comme secret : le serveur confond RS256 et HS256.",
                        severity=Severity.CRITICAL, cvss=9.1, url='(jeton fourni)',
                        category='jwt_alg_confusion', confidence=0.9,
                        evidence="Signature HS256 valide avec la clé publique comme secret.",
                        solution="Fixer explicitement l'algorithme attendu côté serveur ; "
                                 "ne jamais accepter HS* quand on attend RS*.",
                    ))
            except Exception:
                pass

        summary = {s.value: 0 for s in Severity}
        for v in vulns:
            summary[v.severity.value] += 1
        # Revendications affichées SANS valeurs sensibles potentielles entières :
        # on ne renvoie que des métadonnées utiles au tri.
        return {
            'alg': alg,
            'typ': header.get('typ'),
            'claims': sorted(list(payload.keys())),
            'has_exp': 'exp' in payload,
            'vulnerabilities': vulns,
            'summary': summary,
        }
