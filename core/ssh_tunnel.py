# core/ssh_tunnel.py
"""
WOMA — Tunnel SSH dynamique (mode d'anonymat « ssh »).

Ouvre un tunnel vers UN serveur que l'utilisateur contrôle et expose un proxy
SOCKS5 **local** (127.0.0.1) : tout le trafic d'audit ressort alors par l'IP de
CE serveur. Équivalent de `ssh -D`, piloté par WOMA.

Implémentation : **asyncssh** (déjà utilisé par core/ssh_client.py) fournit
nativement `forward_socks()` — un listener SOCKS5 local qui tunnelise à travers
la connexion SSH (le serveur SSH résout le DNS → pas de fuite DNS). Les
connexions asyncssh doivent vivre dans une boucle asyncio stable : on en dédie
une, tournant dans un thread, et on y soumet les opérations (même principe que
core/port_session.py).

Sécurité : le SOCKS n'écoute que sur 127.0.0.1 ; identifiants jamais journalisés.
La sortie par votre serveur est rapide et non bloquée, mais traçable jusqu'à
vous (moins anonyme que Tor) — à réserver à l'audit de VOS plateformes.
"""

import asyncio
import threading
from typing import Dict, Optional

from utils.logger import get_logger

logger = get_logger()


class _LoopThread:
    """Boucle asyncio dédiée tournant dans un thread (propriétaire des tunnels)."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        t = threading.Thread(target=self._run, name='ssh-tunnel-loop', daemon=True)
        t.start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def submit(self, coro, timeout):
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        return fut.result(timeout=timeout)


class _Tunnel:
    def __init__(self, conn, listener, local_port, exit_host):
        self.conn = conn
        self.listener = listener
        self.local_port = local_port
        self.exit_host = exit_host
        self.closed = False      # mis à True par l'observateur quand la connexion tombe

    @property
    def url(self):
        return f'socks5://127.0.0.1:{self.local_port}'


_loop: Optional[_LoopThread] = None
_tunnels: Dict[str, _Tunnel] = {}
_lock = threading.Lock()


def _get_loop() -> _LoopThread:
    global _loop
    if _loop is None:
        with _lock:
            if _loop is None:
                _loop = _LoopThread()
    return _loop


def _key(ssh: Dict) -> str:
    return f"{ssh.get('username', '')}@{ssh.get('host', '')}:{ssh.get('port', 22)}"


async def _aopen(ssh: Dict):
    import asyncssh
    host = ssh['host']
    kwargs = {
        'host': host, 'port': int(ssh.get('port') or 22),
        'username': ssh.get('username'),
        'known_hosts': None,            # serveur contrôlé par l'utilisateur
        'connect_timeout': 15,
    }
    key_path = (ssh.get('key_path') or '').strip()
    password = ssh.get('password') or ''
    if key_path:
        kwargs['client_keys'] = [key_path]
    else:
        kwargs['client_keys'] = None    # pas de clé → mot de passe
    if password:
        kwargs['password'] = password
    conn = await asyncssh.connect(**kwargs)
    # forward_socks(host, port) : 0 = port local libre choisi par asyncssh
    local_port = int(ssh.get('local_port') or 0)
    listener = await conn.forward_socks('127.0.0.1', local_port)
    try:
        actual = listener.get_port()
    except Exception:
        actual = local_port
    return conn, listener, actual, host


def _alive(tunnel: _Tunnel) -> bool:
    return tunnel is not None and not tunnel.closed


async def _watch(tunnel: _Tunnel):
    """Marque le tunnel comme fermé dès que la connexion SSH tombe."""
    try:
        await tunnel.conn.wait_closed()
    except Exception:
        pass
    tunnel.closed = True


def ensure_tunnel(config: Dict) -> Dict:
    """Garantit un tunnel SSH actif et renvoie {url, exit_host} ou {error}.
    Réutilise un tunnel déjà ouvert vers le même serveur."""
    ssh = ((config.get('anonymity') or {}).get('ssh') or {})
    host = (ssh.get('host') or '').strip()
    username = (ssh.get('username') or '').strip()
    if not host or not username:
        return {'error': "Mode SSH : renseignez host et username (serveur que VOUS contrôlez)."}
    if not (ssh.get('key_path') or '').strip() and not (ssh.get('password') or ''):
        return {'error': "Mode SSH : fournissez une clé (key_path) ou un mot de passe."}

    key = _key(ssh)
    with _lock:
        existing = _tunnels.get(key)
        if existing and _alive(existing):
            return {'url': existing.url, 'exit_host': existing.exit_host}
        if existing:
            _tunnels.pop(key, None)

    try:
        conn, listener, port, exit_host = _get_loop().submit(_aopen(dict(ssh, host=host)), 25)
    except Exception as e:
        return {'error': f"Connexion SSH échouée : {type(e).__name__}"}

    tunnel = _Tunnel(conn, listener, port, exit_host)
    with _lock:
        _tunnels[key] = tunnel
    # Observateur de liveness (sur la boucle dédiée)
    try:
        asyncio.run_coroutine_threadsafe(_watch(tunnel), _get_loop().loop)
    except Exception:
        pass
    logger.info(f"🔐 Tunnel SSH actif → sortie via {exit_host} (SOCKS 127.0.0.1:{port})")
    return {'url': tunnel.url, 'exit_host': exit_host}


def close_all():
    with _lock:
        tunnels = list(_tunnels.values())
        _tunnels.clear()
    if not tunnels or _loop is None:
        return

    async def _close(t):
        try:
            t.listener.close()
        except Exception:
            pass
        try:
            t.conn.close()
            await t.conn.wait_closed()
        except Exception:
            pass
    for t in tunnels:
        try:
            _loop.submit(_close(t), 10)
        except Exception:
            pass
