# core/lan_transfer.py
"""
WOMA - Transfert de fichiers entre appareils du même réseau local
Version: Production 1.0

`kra send <hôte[:port]> <chemin-local>` pousse un fichier depuis LA MACHINE
QUI EXÉCUTE WOMA vers une autre instance WOMA (même réseau local ou non —
rien n'empêche techniquement un envoi hors LAN, mais l'usage visé est le
partage entre vos propres appareils). L'appareil destinataire doit lui aussi
faire tourner WOMA : ce n'est pas un transfert générique vers n'importe quel
service, c'est WOMA-à-WOMA.

Authentification = les identifiants WOMA (Basic Auth) DE L'APPAREIL
DESTINATAIRE, exactement les mêmes que ceux utilisés pour se connecter à son
interface web. C'est la barrière de consentement : seul quelqu'un qui
connaît déjà le mot de passe WOMA de l'appareil cible peut y déposer un
fichier — pas de mécanisme d'appairage séparé à maintenir.

Intégrité : SHA-256 calculé côté émetteur ET recalculé côté récepteur,
comparés — tout écart rejette le fichier (voir /api/lan-transfer/receive).
"""

import hashlib
import os
from typing import Dict, Optional

import aiohttp

# Limite volontairement conservatrice pour un outil de convenance LAN — pas
# un outil de sauvegarde/synchronisation de gros volumes.
MAX_SEND_SIZE = 200 * 1024 * 1024  # 200 Mo


def _sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


async def send_file(host: str, port: int, path: str, username: str, password: str,
                     progress_cb=None) -> Dict:
    path = (path or '').strip().strip('"')
    if not path or not os.path.isfile(path):
        raise FileNotFoundError(f"Fichier introuvable sur cette machine : {path}")

    size = os.path.getsize(path)
    if size > MAX_SEND_SIZE:
        raise ValueError(
            f"Fichier trop volumineux ({size // (1024*1024)} Mo) — "
            f"kra send se limite à {MAX_SEND_SIZE // (1024*1024)} Mo."
        )
    if size == 0:
        raise ValueError("Fichier vide.")

    if progress_cb:
        progress_cb(f"[SEND] Calcul du SHA-256 ({size} octets)...")
    digest = _sha256_of(path)
    filename = os.path.basename(path)

    url = f"http://{host}:{port}/api/lan-transfer/receive"
    if progress_cb:
        progress_cb(f"[SEND] Envoi vers {url}...")

    auth = aiohttp.BasicAuth(username, password)
    timeout = aiohttp.ClientTimeout(total=300)
    async with aiohttp.ClientSession(auth=auth, timeout=timeout) as session:
        with open(path, 'rb') as fh:
            data = aiohttp.FormData()
            data.add_field('file', fh, filename=filename, content_type='application/octet-stream')
            data.add_field('sha256', digest)
            async with session.post(url, data=data) as resp:
                if resp.status == 401:
                    raise PermissionError(
                        "Authentification refusée par l'appareil distant "
                        "(identifiants WOMA invalides pour cette machine)."
                    )
                try:
                    body = await resp.json()
                except Exception:
                    body = {}
                if resp.status != 200:
                    raise RuntimeError(body.get('error') or f"Échec HTTP {resp.status}")
                if body.get('sha256') != digest:
                    raise RuntimeError(
                        "Intégrité compromise : le SHA-256 confirmé par l'appareil distant "
                        "ne correspond pas à celui calculé avant l'envoi — fichier rejeté."
                    )
                return {
                    'filename': filename,
                    'size': size,
                    'sha256': digest,
                    'saved_as': body.get('saved_as'),
                }
