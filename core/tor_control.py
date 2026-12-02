# core/tor_control.py
"""
WOMA — Contrôle de Tor (pays de sortie + rotation de circuit).

Parle le protocole de contrôle de Tor (par défaut 127.0.0.1:9051, authentifié
par cookie) pour :
- choisir le PAYS de sortie (ExitNodes {cc} + StrictNodes) ;
- renouveler le circuit (SIGNAL NEWNYM) → nouvelle IP de sortie.

Le port de contrôle est activé par core/tor_launcher.py (mode Desktop). En mode
Web, ou si un Tor externe sans port de contrôle est utilisé, les fonctions
renvoient une erreur claire (la sélection de pays nécessite le contrôle Tor).

Protocole volontairement minimal (socket + lignes), sans dépendance (pas de
stem) — conforme à l'objectif « le moins de dépendances possible ».
"""

import socket
from pathlib import Path
from typing import Dict, Optional

CONTROL_HOST = '127.0.0.1'
CONTROL_PORT = 9051


def _default_cookie_path() -> Optional[str]:
    try:
        from config.paths import DATA_DIR
        p = Path(DATA_DIR) / 'tor' / 'control_auth_cookie'
        return str(p) if p.is_file() else None
    except Exception:
        return None


class TorControlError(Exception):
    pass


class TorController:
    def __init__(self, host: str = CONTROL_HOST, port: int = CONTROL_PORT,
                 cookie_path: Optional[str] = None, password: str = ''):
        self.host = host
        self.port = port
        self.cookie_path = cookie_path or _default_cookie_path()
        self.password = password or ''
        self.sock = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *a):
        self.close()

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=5)
        self.sock.settimeout(5)
        self._authenticate()

    def close(self):
        try:
            if self.sock:
                self._send('QUIT')
                self.sock.close()
        except Exception:
            pass
        self.sock = None

    def _send(self, line: str):
        self.sock.sendall((line + '\r\n').encode('utf-8', 'replace'))

    def _read_reply(self):
        """Lit une réponse (gère les réponses multi-lignes). Renvoie (code, texte)."""
        data = b''
        while True:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            data += chunk
            # Fin de réponse : une ligne « NNN <texte> » (espace après le code)
            lines = data.split(b'\r\n')
            for ln in lines:
                if len(ln) >= 4 and ln[3:4] == b' ' and ln[:3].isdigit():
                    code = int(ln[:3])
                    return code, data.decode('utf-8', 'replace')
        return 0, data.decode('utf-8', 'replace')

    def _authenticate(self):
        # 1) Cookie (méthode par défaut de WOMA)
        if self.cookie_path:
            try:
                cookie = Path(self.cookie_path).read_bytes()
                self._send(f'AUTHENTICATE {cookie.hex()}')
                code, _ = self._read_reply()
                if code == 250:
                    return
            except Exception:
                pass
        # 2) Mot de passe
        if self.password:
            self._send(f'AUTHENTICATE "{self.password}"')
            code, _ = self._read_reply()
            if code == 250:
                return
        # 3) Sans authentification (rare)
        self._send('AUTHENTICATE')
        code, _ = self._read_reply()
        if code == 250:
            return
        raise TorControlError("Authentification au port de contrôle Tor refusée.")

    def _cmd(self, line: str) -> str:
        self._send(line)
        code, text = self._read_reply()
        if code != 250:
            raise TorControlError(f"Commande refusée ({code}) : {line}")
        return text

    # --- API ---
    def set_exit_country(self, cc: str):
        """Force la sortie dans un pays (code ISO, ex. 'fr'). Renouvelle le circuit."""
        cc = (cc or '').strip().lower()
        if len(cc) != 2 or not cc.isalpha():
            raise TorControlError("Code pays invalide (2 lettres, ex. FR, US, CI).")
        self._cmd(f'SETCONF ExitNodes={{{cc}}} StrictNodes=1')
        self._cmd('SIGNAL NEWNYM')

    def reset_exit_country(self):
        self._cmd('RESETCONF ExitNodes StrictNodes')
        self._cmd('SIGNAL NEWNYM')

    def new_identity(self):
        """Nouveau circuit (nouvelle IP de sortie)."""
        self._cmd('SIGNAL NEWNYM')


def _controller_from_config(config: Dict) -> TorController:
    tc = ((config.get('anonymity') or {}).get('tor_control') or {})
    return TorController(
        host=tc.get('host', CONTROL_HOST),
        port=int(tc.get('port', CONTROL_PORT)),
        cookie_path=tc.get('cookie_path') or None,
        password=tc.get('password', ''),
    )


def apply_exit_country(config: Dict, cc: str) -> Dict:
    """Applique le pays de sortie Tor. Renvoie {ok} ou {error}."""
    try:
        with _controller_from_config(config) as c:
            if cc:
                c.set_exit_country(cc)
            else:
                c.reset_exit_country()
        return {'ok': True}
    except Exception as e:
        return {'error': f"Contrôle Tor indisponible : {type(e).__name__}. "
                         "La sélection de pays nécessite Tor avec port de contrôle "
                         "(mode Desktop de WOMA)."}


def new_identity(config: Dict) -> Dict:
    """Renouvelle le circuit Tor (nouvelle IP de sortie). Renvoie {ok} ou {error}."""
    try:
        with _controller_from_config(config) as c:
            c.new_identity()
        return {'ok': True}
    except Exception as e:
        return {'error': f"Contrôle Tor indisponible : {type(e).__name__}."}
