#!/usr/bin/env python3
# desktop.py — Lanceur de WOMA en mode Desktop (exécutable Windows / Linux)
"""
Point d'entrée de la version installable de WOMA.

Rôle :
  1. forcer le mode Desktop (données dans le dossier utilisateur du système,
     voir config/paths.py) et l'écoute sur 127.0.0.1 uniquement ;
  2. empêcher deux instances simultanées (elles écriraient les mêmes fichiers) :
     si WOMA tourne déjà, on rouvre simplement son interface ;
  3. choisir un port libre ;
  4. démarrer Tor (celui du PC s'il existe, sinon le Tor intégré, voir
     core/tor_launcher.py) et l'arrêter à la fermeture ;
  5. démarrer le serveur WOMA (app.py, inchangé) ;
  6. ouvrir le navigateur : sur le lien de configuration initiale si aucun
     compte n'existe, sinon sur l'interface.

La version Web n'utilise PAS ce fichier : elle se lance toujours avec app.py.
"""

import os
import socket
import sys
import threading
import webbrowser
import secrets
from pathlib import Path

PREFERRED_PORT = 5000
HOST = '127.0.0.1'


def _port_answers(port: int) -> bool:
    """Vrai si un serveur écoute déjà sur ce port local."""
    try:
        with socket.create_connection((HOST, port), timeout=0.5):
            return True
    except OSError:
        return False


def _free_port(preferred: int) -> int:
    """Port préféré s'il est libre, sinon un port libre attribué par le système."""
    for candidate in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((HOST, candidate))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("Aucun port local disponible")


def _hold_installer_mutex():
    """Windows : déclare WOMA « en cours d'exécution » via un mutex nommé.
    L'installateur et le désinstalleur (directive AppMutex de packaging/woma.iss)
    le détectent et demandent de fermer WOMA avant de remplacer ses fichiers.
    Le mutex vit tant que le processus tourne ; Windows le libère à la sortie."""
    if sys.platform != 'win32':
        return []
    import ctypes
    kernel32 = ctypes.windll.kernel32
    # Nom local + nom global : couvre aussi les autres sessions Windows ouvertes
    return [kernel32.CreateMutexW(None, False, name)
            for name in ('WOMA_Desktop_Running', 'Global\\WOMA_Desktop_Running')]


def _read_lock(lock_file: Path):
    try:
        return int(lock_file.read_text(encoding='utf-8').strip())
    except (OSError, ValueError):
        return None


def main() -> int:
    # Le mode et l'interface d'écoute sont imposés AVANT d'importer WOMA :
    # config/paths.py et app.py les lisent à l'import.
    os.environ['WOMA_MODE'] = 'desktop'
    os.environ['WOMA_HOST'] = HOST
    os.environ.pop('WOMA_ALLOWED_HOSTS', None)   # loopback uniquement
    os.environ['WOMA_DEBUG'] = 'false'

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from config.paths import DATA_DIR

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_file = DATA_DIR / 'woma.lock'

    # Instance déjà active → on rouvre son interface au lieu d'en lancer une 2e.
    running_port = _read_lock(lock_file)
    if running_port and _port_answers(running_port):
        print(f"WOMA est déjà ouvert : http://{HOST}:{running_port}/")
        webbrowser.open(f"http://{HOST}:{running_port}/")
        return 0

    try:
        requested = int(os.environ.get('WOMA_PORT', PREFERRED_PORT))
    except ValueError:
        requested = PREFERRED_PORT
    port = _free_port(requested)
    os.environ['WOMA_PORT'] = str(port)
    _mutex_handles = _hold_installer_mutex()   # référence gardée jusqu'à la sortie

    # Token du lien de configuration initiale : connu du lanceur pour ouvrir
    # directement la bonne page ; app.py ne l'utilise que si aucun compte n'existe.
    os.environ['WOMA_SETUP_TOKEN'] = secrets.token_urlsafe(32)

    # Tor (anonymisation activée par défaut) : on réutilise un Tor déjà présent
    # sur le PC, sinon on démarre celui qui est livré avec WOMA.
    from core.tor_launcher import TorLauncher
    tor = TorLauncher()
    tor_state = tor.start()
    print({
        'existing': "Tor : un Tor déjà installé sur ce PC sera utilisé.",
        'started': "Tor : démarrage du Tor intégré, connexion au réseau en cours…",
        'missing': "Tor : non disponible. Les scans anonymisés resteront bloqués "
                   "tant que Tor n'est pas lancé ou que l'anonymat n'est pas désactivé.",
        'failed': "Tor : le Tor intégré n'a pas pu démarrer (voir tor.log). Les scans "
                  "anonymisés resteront bloqués.",
    }[tor_state])

    try:
        return _serve(port, lock_file)
    finally:
        tor.stop()


def _serve(port: int, lock_file: Path) -> int:
    """Démarre le serveur WOMA et ouvre le navigateur ; rend la main à l'arrêt."""
    import app as woma   # initialise WOMA (configuration, moteurs, authentification)
    from werkzeug.serving import make_server

    server = make_server(HOST, port, woma.app, threaded=True)
    lock_file.write_text(str(port), encoding='utf-8')

    # Scans récurrents programmés (même boucle que le mode Web)
    threading.Thread(target=woma._scheduler_loop, daemon=True).start()

    setup_token = woma._setup_state['token']
    url = f"http://{HOST}:{port}/setup/{setup_token}" if setup_token else f"http://{HOST}:{port}/"
    threading.Timer(1.0, webbrowser.open, args=(url,)).start()

    print("=" * 60)
    print(f"WOMA est prêt : http://{HOST}:{port}/")
    print("Le navigateur va s'ouvrir automatiquement.")
    print("Fermez cette fenêtre (ou Ctrl+C) pour arrêter WOMA.")
    print("=" * 60)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        # On ne retire le verrou que s'il désigne bien cette instance.
        if _read_lock(lock_file) == port:
            try:
                lock_file.unlink()
            except OSError:
                pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
