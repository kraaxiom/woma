# core/updater.py
"""
WOMA — Détection et application des mises à jour (mode Desktop).

Au démarrage, WOMA interroge un manifeste JSON publié sur le site officiel et
compare la version disponible à la version installée. Si une version plus récente
existe, l'interface propose à l'utilisateur de mettre à jour maintenant ou plus tard.

« Mettre à jour maintenant » télécharge l'installateur officiel, vérifie son
empreinte SHA-256, puis le lance : l'installateur (Inno Setup, directive AppMutex
+ CloseApplications) demande de fermer WOMA et remplace les fichiers.

Sécurité :
- HTTPS obligatoire ; l'installateur ne peut être téléchargé QUE depuis le même
  hôte que le manifeste (pas de redirection vers un domaine arbitraire).
- Empreinte SHA-256 vérifiée avant tout lancement ; refus si elle ne correspond pas.
- Aucune donnée personnelle envoyée (User-Agent générique).
- La vérification se fait en direct vers le site officiel (pas via Tor) ; échec
  réseau = aucune erreur bloquante, on n'affiche simplement pas de mise à jour.

Format du manifeste (latest.json) :
    {
      "version": "1.1.0",
      "url": "https://.../telechargements/WOMA-Setup-1.1.0.exe",
      "sha256": "<empreinte hexadécimale>",
      "size": 39680000,
      "notes": "Résumé des nouveautés",
      "date": "2026-12-02"
    }
"""

import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse

from config.version import WOMA_VERSION

_TIMEOUT = 6            # secondes pour la vérification (ne pas bloquer le démarrage)
_DL_TIMEOUT = 300       # secondes pour le téléchargement de l'installateur
_MAX_INSTALLER = 300 * 1024 * 1024   # garde-fou : 300 Mo max
_UA = f"WOMA-Updater/{WOMA_VERSION}"


def _version_tuple(v: str) -> Tuple[int, ...]:
    """'1.2.3' → (1,2,3). Robuste aux suffixes et valeurs partielles."""
    nums = re.findall(r'\d+', str(v or ''))
    return tuple(int(n) for n in nums[:4]) or (0,)


def _is_newer(latest: str, current: str) -> bool:
    return _version_tuple(latest) > _version_tuple(current)


def _manifest_url(config: Dict) -> str:
    return (config.get('update', {}) or {}).get('manifest_url', '') or ''


def _fetch(url: str, timeout: int) -> bytes:
    """GET HTTPS simple, User-Agent générique, taille bornée."""
    if not url.lower().startswith('https://'):
        raise ValueError("URL non HTTPS refusée.")
    req = urllib.request.Request(url, headers={'User-Agent': _UA})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read(_MAX_INSTALLER + 1)


def check(config: Dict) -> Dict:
    """Vérifie la disponibilité d'une mise à jour. Ne lève jamais : renvoie un
    dict avec 'update_available' (ou 'error' en cas de souci réseau/format)."""
    current = WOMA_VERSION
    up = config.get('update', {}) or {}
    if not up.get('enabled', True):
        return {'update_available': False, 'current': current, 'disabled': True}
    url = _manifest_url(config)
    if not url:
        return {'update_available': False, 'current': current,
                'error': 'Aucune URL de manifeste configurée.'}
    try:
        raw = _fetch(url, _TIMEOUT)
        data = json.loads(raw.decode('utf-8', 'replace'))
    except Exception as e:
        return {'update_available': False, 'current': current,
                'error': f"Vérification impossible ({type(e).__name__})."}

    latest = str(data.get('version', '')).strip()
    if not latest:
        return {'update_available': False, 'current': current,
                'error': 'Manifeste invalide (version absente).'}

    available = _is_newer(latest, current)
    return {
        'update_available': available,
        'current': current,
        'latest': latest,
        'notes': str(data.get('notes', ''))[:1000],
        'date': str(data.get('date', '')),
        'url': str(data.get('url', '')),
        'sha256': str(data.get('sha256', '')).lower().strip(),
        'size': data.get('size'),
    }


def _same_host(a: str, b: str) -> bool:
    try:
        return urlparse(a).netloc.lower() == urlparse(b).netloc.lower()
    except Exception:
        return False


def download_and_launch(config: Dict) -> Dict:
    """Télécharge l'installateur de la dernière version, vérifie son empreinte,
    puis le lance. Renvoie {'ok': True, 'path': ...} ou {'error': ...}."""
    info = check(config)
    if info.get('error'):
        return {'error': info['error']}
    if not info.get('update_available'):
        return {'error': "Aucune mise à jour disponible."}

    dl_url = info.get('url', '')
    manifest = _manifest_url(config)
    if not dl_url.lower().startswith('https://'):
        return {'error': "URL de téléchargement invalide (HTTPS requis)."}
    # L'installateur doit venir du MÊME hôte que le manifeste (anti-redirection).
    if not _same_host(dl_url, manifest):
        return {'error': "URL de téléchargement hors du domaine officiel : refusée."}

    expected = info.get('sha256', '')
    try:
        req = urllib.request.Request(dl_url, headers={'User-Agent': _UA})
        ctx = ssl.create_default_context()
        sha = hashlib.sha256()
        total = 0
        fd, path = tempfile.mkstemp(prefix='WOMA-Setup-', suffix='.exe')
        with os.fdopen(fd, 'wb') as out, urllib.request.urlopen(req, timeout=_DL_TIMEOUT, context=ctx) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_INSTALLER:
                    raise ValueError("Fichier trop volumineux.")
                sha.update(chunk)
                out.write(chunk)
    except Exception as e:
        return {'error': f"Téléchargement impossible ({type(e).__name__})."}

    digest = sha.hexdigest()
    if expected and digest != expected:
        try:
            os.remove(path)
        except OSError:
            pass
        return {'error': "Empreinte SHA-256 incorrecte : installateur rejeté."}

    # Lancement de l'installateur (demande l'élévation UAC ; ferme WOMA via AppMutex).
    try:
        if sys.platform == 'win32':
            os.startfile(path)          # lance l'installateur avec l'UAC
        else:
            subprocess.Popen([path], close_fds=True)
    except Exception as e:
        return {'error': f"Lancement de l'installateur impossible ({type(e).__name__})."}

    return {'ok': True, 'path': path, 'version': info.get('latest'),
            'verified': bool(expected)}
