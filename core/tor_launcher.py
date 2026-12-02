# core/tor_launcher.py
"""
Démarrage du Tor embarqué dans la version Desktop de WOMA.

Principe :
  * si un Tor répond déjà sur le PC (service Tor 9050 ou Tor Browser 9150),
    on l'utilise tel quel : rien n'est lancé ;
  * sinon, on démarre le tor.exe livré dans vendor/tor/ sur 127.0.0.1:9050,
    le port que WOMA utilise par défaut (proxy.socks dans la configuration) ;
  * Tor est rattaché au processus WOMA (__OwningControllerProcess) : si WOMA
    s'arrête, même brutalement, Tor s'arrête de lui-même.

Utilisé uniquement par desktop.py : la version Web (app.py) ne lance jamais Tor.
"""

import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

from config.paths import RESOURCE_DIR, DATA_DIR, LOGS_DIR

TOR_HOST = '127.0.0.1'
TOR_SOCKS_PORT = 9050
TOR_CONTROL_PORT = 9051          # port de contrôle (pays de sortie, rotation de circuit)
KNOWN_TOR_PORTS = (9050, 9150)   # service Tor / Tor Browser


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection((TOR_HOST, port), timeout=0.5):
            return True
    except OSError:
        return False


def bundled_tor_exe():
    """Chemin du Tor embarqué, ou None s'il n'est pas livré (ex. mode source Linux)."""
    name = 'tor.exe' if sys.platform == 'win32' else 'tor'
    exe = RESOURCE_DIR / 'vendor' / 'tor' / name
    return exe if exe.is_file() else None


class TorLauncher:
    """Cycle de vie du Tor embarqué : start() au lancement, stop() à l'arrêt."""

    def __init__(self):
        self.process = None
        self.bootstrapped = threading.Event()

    def start(self) -> str:
        """Retourne l'état :
        'existing' — un Tor tourne déjà sur le PC, il sera utilisé ;
        'started'  — le Tor embarqué a été lancé ;
        'missing'  — aucun Tor disponible (pas de binaire embarqué) ;
        'failed'   — le Tor embarqué n'a pas pu démarrer (détail dans tor.log)."""
        if any(_port_open(p) for p in KNOWN_TOR_PORTS):
            return 'existing'
        exe = bundled_tor_exe()
        if exe is None:
            return 'missing'

        tor_data = DATA_DIR / 'tor'
        tor_data.mkdir(parents=True, exist_ok=True)
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        # Fichiers torrc volontairement absents : seule la configuration passée
        # ici s'applique (aucun torrc système ou résiduel n'est pris en compte).
        missing_torrc = str(tor_data / 'torrc')
        args = [
            str(exe),
            '-f', missing_torrc,
            '--defaults-torrc', missing_torrc + '-defaults',
            '--ignore-missing-torrc',
            '--DataDirectory', str(tor_data),
            '--SocksPort', f'{TOR_HOST}:{TOR_SOCKS_PORT}',
            # Port de contrôle (authentifié par cookie) : permet à WOMA de choisir
            # le pays de sortie et de renouveler le circuit. Lié à 127.0.0.1 et
            # protégé par cookie d'authentification (lecture locale uniquement).
            '--ControlPort', f'{TOR_HOST}:{TOR_CONTROL_PORT}',
            '--CookieAuthentication', '1',
            '--ClientOnly', '1',
            '--AvoidDiskWrites', '1',
            '--Log', 'notice stdout',
            '--__OwningControllerProcess', str(os.getpid()),
        ]
        # Chemin du cookie d'authentification du port de contrôle (pour tor_control.py)
        self.control_cookie = str(tor_data / 'control_auth_cookie')
        # Pas de fenêtre console supplémentaire sous Windows
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
        try:
            self.process = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, creationflags=flags,
                cwd=str(tor_data), text=True, encoding='utf-8', errors='replace')
        except OSError as exc:
            self._write_log_line(f"Impossible de lancer Tor : {exc}")
            return 'failed'

        threading.Thread(target=self._read_output, daemon=True).start()
        return 'started'

    def _write_log_line(self, line: str) -> None:
        try:
            LOGS_DIR.mkdir(parents=True, exist_ok=True)
            with open(LOGS_DIR / 'tor.log', 'a', encoding='utf-8') as f:
                f.write(line.rstrip('\n') + '\n')
        except OSError:
            pass

    def _read_output(self) -> None:
        """Lit en continu la sortie de Tor (sinon le tuyau se remplit et Tor se
        bloque), l'enregistre dans tor.log et signale la fin du bootstrap."""
        log_path = LOGS_DIR / 'tor.log'
        try:
            with open(log_path, 'w', encoding='utf-8') as log:
                for line in self.process.stdout:
                    log.write(line)
                    log.flush()
                    if 'Bootstrapped 100%' in line:
                        self.bootstrapped.set()
                        print("Tor : connecté au réseau, l'anonymisation est active.")
        except (OSError, ValueError):
            pass

    def wait_until_ready(self, timeout: float) -> bool:
        return self.bootstrapped.wait(timeout)

    def stop(self) -> None:
        if self.process is None or self.process.poll() is not None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
