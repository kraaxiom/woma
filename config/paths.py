# config/paths.py
"""
Source unique des chemins de WOMA.

Deux familles de chemins, à ne jamais mélanger :

  RESOURCE_DIR — ressources en LECTURE SEULE livrées avec l'application
                 (templates, data/, config/payloads/, modules/). En mode
                 source c'est la racine du projet ; dans un exécutable
                 (PyInstaller / Nuitka) c'est le dossier où l'outil de build
                 a déposé ces fichiers. Dans les deux cas : le parent du
                 dossier qui contient ce fichier.

  DATA_DIR     — données MODIFIABLES propres à l'installation
                 (config/identity.yaml, network.yaml, schedules.json,
                 clé de signature, output/ : rapports, historique, loot…).
                   * WOMA_DATA_DIR défini        → ce dossier ;
                   * mode Desktop / exécutable   → dossier utilisateur du système
                     (Windows : %APPDATA%\\WOMA ; Linux : $XDG_DATA_HOME/woma
                      ou ~/.local/share/woma ; macOS : ~/Library/Application Support/WOMA) ;
                   * sinon (mode Web, actuel)    → RESOURCE_DIR : comportement
                     historique inchangé (config/ et output/ à la racine du projet).

Ce module n'importe que la bibliothèque standard : il peut être importé
partout (core/, scanners/, utils/) sans risque d'import circulaire.
"""

import os
import sys
from pathlib import Path

APP_NAME = 'WOMA'

RESOURCE_DIR = Path(__file__).resolve().parent.parent


def is_desktop_mode() -> bool:
    """Vrai pour le mode Desktop : forcé par le lanceur (WOMA_MODE=desktop)
    ou détecté quand le code tourne dans un exécutable PyInstaller
    (sys.frozen) ou Nuitka (variable globale __compiled__)."""
    if os.environ.get('WOMA_MODE', '').strip().lower() == 'desktop':
        return True
    return bool(getattr(sys, 'frozen', False) or '__compiled__' in globals())


def _user_data_dir() -> Path:
    """Dossier de données utilisateur standard du système d'exploitation."""
    if sys.platform == 'win32':
        base = os.environ.get('APPDATA') or str(Path.home() / 'AppData' / 'Roaming')
        return Path(base) / APP_NAME
    if sys.platform == 'darwin':
        return Path.home() / 'Library' / 'Application Support' / APP_NAME
    base = os.environ.get('XDG_DATA_HOME') or str(Path.home() / '.local' / 'share')
    return Path(base) / APP_NAME.lower()


def _resolve_data_dir() -> Path:
    override = os.environ.get('WOMA_DATA_DIR', '').strip()
    if override:
        return Path(override).expanduser().resolve()
    if is_desktop_mode():
        return _user_data_dir()
    return RESOURCE_DIR


DATA_DIR = _resolve_data_dir()

# --- Ressources (lecture seule) ---
TEMPLATES_DIR = RESOURCE_DIR / 'templates'
PAYLOADS_DIR = RESOURCE_DIR / 'config' / 'payloads'
RESOURCE_DATA_DIR = RESOURCE_DIR / 'data'
SIGNATURES_DIR = RESOURCE_DATA_DIR / 'signatures'

# --- Données de l'installation (modifiables) ---
CONFIG_DIR = DATA_DIR / 'config'
SIGNING_KEY_DIR = CONFIG_DIR / 'signing_key'
OUTPUT_DIR = DATA_DIR / 'output'
REPORTS_DIR = OUTPUT_DIR / 'reports'
LOGS_DIR = OUTPUT_DIR / 'logs'

# Fichier .env : en mode Desktop il vit avec les données de l'installation ;
# en mode Web, None = recherche standard de python-dotenv (comportement actuel).
ENV_FILE = (DATA_DIR / '.env') if is_desktop_mode() else None
