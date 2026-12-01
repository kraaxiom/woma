# core/soft_404.py
"""
WOMA - Détection de faux 404 (soft-404) — anti faux positifs
==============================================================
Beaucoup de sites renvoient un statut 200 même pour une URL inexistante :
page d'erreur personnalisée sans vrai code 404, SPA à routage "catch-all"
qui sert toujours index.html, framework qui redirige les chemins inconnus
vers l'accueil/login... Un module qui teste juste `status == 200` pour
conclure "ce fichier/dossier existe" tombe systématiquement dans ce piège
— c'est la cause racine des faux positifs massifs remontés sur les scans
complets (fichiers/dossiers annoncés comme existants qui ne le sont pas).

Algorithme (repris et partagé depuis core/mapper.py, déjà utilisé et
validé en production par `kra repertory`) :
  1. Calibrage : interroge 2-3 chemins aléatoires connus pour NE PAS
     exister, mémorise leur code de statut + une empreinte de contenu
     robuste (taille + hash MD5 du texte normalisé, chiffres et
     attributs href/src/action neutralisés pour ignorer les variations
     mineures type CSRF token/timestamp).
  2. Vérification : une réponse n'est considérée "trouvée" que si son
     statut ET son empreinte diffèrent significativement de la ligne de
     base calibrée — jamais sur la seule foi d'un statut 200.

Un calibrage par cible (pas par module) : le résultat est mis en cache en
mémoire process (clé = domaine) pour qu'un scan complet à 107 modules ne
déclenche pas 107 calibrages redondants contre la même cible.
"""

import asyncio
import hashlib
import random
import re
import string
import time
from typing import Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse

_CACHE: Dict[str, "SiteBaseline"] = {}
_CACHE_TTL = 600  # 10 min — assez pour couvrir un scan complet, pas assez pour figer un site qui change
_locks: Dict[str, asyncio.Lock] = {}


def _signature(text: str) -> Tuple[int, str]:
    t = text or ''
    norm = re.sub(r'\d+', '', t)
    norm = re.sub(r'(?:href|src|action)\s*=\s*["\'][^"\']*["\']', '', norm)
    return (len(t), hashlib.md5(norm.encode('utf-8', 'ignore')).hexdigest())


class SiteBaseline:
    """Empreinte 404/catch-all d'UN site, calibrée une seule fois."""

    def __init__(self):
        self.status: Optional[int] = None
        self.sigs: list = []
        self.catch_all: bool = False
        self.calibrated_at: float = 0.0

    def looks_found(self, status: int, text: str) -> bool:
        """Vrai si la réponse correspond à une VRAIE ressource (et non un
        soft-404/catch-all). Ne JAMAIS déduire l'existence du seul statut 200."""
        if status in (301, 302, 307, 308, 401, 403):
            return True   # existe (redirection ou accès refusé — pas "introuvable")
        if status != 200:
            return False
        if self.status is None or self.status != 200:
            # La cible renvoie un vrai 404 pour l'inexistant : un 200 ailleurs
            # est donc significatif par construction, pas besoin de comparer.
            return True
        sig = _signature(text)
        for s in self.sigs:
            if sig[1] == s[1]:
                return False   # contenu strictement identique au 404/catch-all
            # Tolérance proportionnelle à la taille : un plancher fixe trop
            # généreux (ex. 64 octets) écrase le signal sur les petites
            # réponses — un fichier sensible de quelques dizaines d'octets
            # (ex. .env minimal) doit rester distinguable d'une page d'erreur
            # tout aussi petite. Le plancher n'intervient que pour les
            # grandes pages, où le bruit dynamique (session/CSRF/pub) justifie
            # une marge plus large.
            tol = 64 if s[0] > 1000 else max(16, int(s[0] * 0.05))
            if abs(sig[0] - s[0]) <= tol:
                return False   # taille quasi identique → très probablement un soft-404
        return True


async def get_baseline(http_client, base_url: str) -> SiteBaseline:
    """Retourne l'empreinte 404 de `base_url`, en calibrant si besoin (mise
    en cache process, TTL 10 min). `http_client` doit exposer une méthode
    `get(url)` async retournant (text, status, headers) — c'est déjà le
    contrat de SecureHTTPClient utilisé par tous les modules WOMA."""
    parsed = urlparse(base_url)
    domain_key = f"{parsed.scheme}://{parsed.netloc}"

    cached = _CACHE.get(domain_key)
    if cached and (time.time() - cached.calibrated_at) < _CACHE_TTL:
        return cached

    lock = _locks.setdefault(domain_key, asyncio.Lock())
    async with lock:
        # Un autre module a peut-être calibré pendant qu'on attendait le lock.
        cached = _CACHE.get(domain_key)
        if cached and (time.time() - cached.calibrated_at) < _CACHE_TTL:
            return cached

        baseline = SiteBaseline()
        try:
            for _ in range(2):
                rand = 'woma_' + ''.join(random.choices(string.ascii_lowercase, k=12))
                text, status, _ = await http_client.get(urljoin(domain_key + '/', rand))
                if baseline.status is None:
                    baseline.status = status
                baseline.sigs.append(_signature(text))
            rand_dir = 'woma_' + ''.join(random.choices(string.ascii_lowercase, k=10))
            text2, status2, _ = await http_client.get(urljoin(domain_key + '/', rand_dir + '/'))
            baseline.sigs.append(_signature(text2))
            baseline.catch_all = (baseline.status == 200 and baseline.sigs[0][0] > 150)
        except Exception:
            # Calibrage impossible (cible injoignable pendant le calibrage) :
            # on retombe sur un comportement conservateur — statut inconnu,
            # donc looks_found() traitera tout 200 comme potentiellement réel
            # SANS comparaison de contenu (moins agressif contre les faux
            # positifs, mais on ne bloque jamais un scan sur cet échec).
            baseline.status = None

        baseline.calibrated_at = time.time()
        _CACHE[domain_key] = baseline
        return baseline
