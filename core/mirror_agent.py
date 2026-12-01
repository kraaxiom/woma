# core/mirror_agent.py
"""
WOMA - Miroir d'écran Android (kra devices / kra mirror)
Version: Production 1.0

Objectif : miroir d'écran + contrôle input + partage audio d'un appareil
Android RELIÉ (USB ou ADB sans fil déjà appairé par l'utilisateur dans les
Options développeur) vers le PC qui exécute WOMA.

WOMA NE réimplémente PAS le pipeline vidéo/ADB — il orchestre les deux
outils open-source de référence déjà installés par l'opérateur :
  - adb (Android Platform Tools) : détection des appareils reliés.
  - scrcpy (Genymobile) : miroir d'écran + input + audio, fenêtre native.

Cette approche est volontairement honnête sur ses limites : sans ces deux
binaires dans le PATH, WOMA ne fait RIEN de plus qu'indiquer comment les
installer — jamais de téléchargement/exécution automatique d'un binaire
tiers à la place de l'utilisateur.

Consentement : un appareil Android n'apparaît dans `adb devices` que si son
propriétaire a explicitement activé le débogage USB/sans fil ET autorisé
CE poste précis (popup RSA affichée sur le téléphone au premier branchement)
— WOMA ne peut techniquement pas contourner cette étape, elle est imposée
par Android lui-même.
"""

import asyncio
import re
import shutil
import subprocess
from typing import Dict, List, Optional

from utils.logger import LoggerMixin

# Format d'un numéro de série ADB : alphanumérique + . : - _ (ex USB serial,
# ou "192.168.1.42:5555" pour l'ADB sans fil). Validé avant tout subprocess
# pour ne jamais transmettre de valeur inattendue, même si argv (pas de
# shell=True) empêche déjà toute injection de commande.
_ADB_SERIAL_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9_.:-]{0,63})$')


def _tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _missing_tools_message() -> str:
    missing = []
    if not _tool_available('adb'):
        missing.append('adb (Android Platform Tools)')
    if not _tool_available('scrcpy'):
        missing.append('scrcpy (Genymobile)')
    return (
        "Outil(s) manquant(s) dans le PATH : " + ', '.join(missing) + ". "
        "WOMA orchestre ces outils open-source existants plutôt que de "
        "réimplémenter un pipeline vidéo/ADB — installez-les puis relancez."
    )


def validate_serial(serial: str) -> str:
    serial = (serial or '').strip()
    if not serial or not _ADB_SERIAL_RE.match(serial):
        raise ValueError(f"Numéro de série ADB invalide : « {serial} ».")
    return serial


async def list_devices() -> List[Dict]:
    """`kra devices` — liste les appareils Android déjà appairés et reliés
    (USB ou ADB sans fil). Ne fait qu'appeler `adb devices -l` — n'importe
    quel appareil absent de cette liste n'a simplement pas été autorisé par
    son propriétaire, WOMA n'a aucun moyen (et ne cherche aucun moyen) de
    passer outre."""
    if not _tool_available('adb'):
        raise RuntimeError(_missing_tools_message())

    proc = await asyncio.create_subprocess_exec(
        'adb', 'devices', '-l',
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
    text = out.decode('utf-8', errors='replace')

    devices = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('List of devices') or line.startswith('*'):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        info = {'serial': serial, 'state': state, 'model': None, 'transport': None}
        for token in parts[2:]:
            if token.startswith('model:'):
                info['model'] = token.split(':', 1)[1]
            elif token.startswith('transport_id:'):
                info['transport'] = token.split(':', 1)[1]
        devices.append(info)
    return devices


class MirrorManager(LoggerMixin):
    """Suit les sessions scrcpy lancées par WOMA (une fenêtre native par
    appareil). Un simple dict en mémoire — pas de persistance nécessaire,
    une session ne survit de toute façon pas à un redémarrage du serveur."""

    def __init__(self):
        self._sessions: Dict[str, subprocess.Popen] = {}

    def start(self, serial: str, audio: bool = True) -> Dict:
        serial = validate_serial(serial)
        if not _tool_available('adb') or not _tool_available('scrcpy'):
            raise RuntimeError(_missing_tools_message())

        existing = self._sessions.get(serial)
        if existing and existing.poll() is None:
            return {'serial': serial, 'pid': existing.pid, 'status': 'already_running'}

        argv = ['scrcpy', '-s', serial, '--window-title', f'WOMA — {serial}']
        if not audio:
            argv.append('--no-audio')

        try:
            proc = subprocess.Popen(argv)
        except FileNotFoundError:
            raise RuntimeError(_missing_tools_message())

        self._sessions[serial] = proc
        self.logger.info(f"[MIRROR] scrcpy démarré pour {serial} (pid={proc.pid})")
        return {'serial': serial, 'pid': proc.pid, 'status': 'started'}

    def stop(self, serial: str) -> Dict:
        serial = validate_serial(serial)
        proc = self._sessions.get(serial)
        if not proc or proc.poll() is not None:
            self._sessions.pop(serial, None)
            return {'serial': serial, 'status': 'not_running'}
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        self._sessions.pop(serial, None)
        return {'serial': serial, 'status': 'stopped'}

    def status(self) -> List[Dict]:
        alive = []
        for serial, proc in list(self._sessions.items()):
            running = proc.poll() is None
            if not running:
                self._sessions.pop(serial, None)
                continue
            alive.append({'serial': serial, 'pid': proc.pid, 'status': 'running'})
        return alive
