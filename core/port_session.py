# core/port_session.py
"""
WOMA — Sessions de communication persistantes avec un port ouvert.

Contrairement à `kra connect` (one-shot), ce module maintient une connexion TCP
**ouverte** pour dialoguer en plusieurs échanges (comme netcat/telnet) : ouvrir,
envoyer, recevoir, puis fermer. Idéal pour les protocoles conversationnels
(SMTP, FTP, Redis, IRC, services maison…).

Architecture : un **thread dédié** fait tourner une boucle asyncio qui possède
toutes les connexions. Les requêtes HTTP (qui s'exécutent dans d'autres threads)
soumettent leurs opérations à cette boucle via run_coroutine_threadsafe — ainsi
les flux asyncio restent attachés à une seule boucle stable entre deux requêtes.

Anonymat : si l'anonymisation est active, la connexion passe par Tor (SOCKS),
comme pour `kra connect`. Sessions limitées en nombre et expirées après inactivité.
"""

import asyncio
import secrets
import threading
import time
from typing import Dict, Optional

from core.port_comm import (open_tcp, read_stream, _printable, _hexdump, _is_text)

MAX_SESSIONS = 10          # garde-fou : pas plus de connexions simultanées
IDLE_TIMEOUT = 300         # fermeture automatique après 5 min d'inactivité
MAX_READ = 65536           # octets lus au maximum par réception


class _Session:
    __slots__ = ('id', 'host', 'port', 'reader', 'writer', 'via_tor', 'tls',
                 'opened', 'last', 'sent', 'recv')

    def __init__(self, sid, host, port, reader, writer, via_tor, tls):
        self.id = sid
        self.host = host
        self.port = port
        self.reader = reader
        self.writer = writer
        self.via_tor = via_tor
        self.tls = tls
        self.opened = time.time()
        self.last = time.time()
        self.sent = 0
        self.recv = 0


class PortSessionManager:
    """Gestionnaire thread-safe de sessions de port (singleton applicatif)."""

    def __init__(self):
        self._sessions: Dict[str, _Session] = {}
        self._lock = threading.Lock()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, name='port-session-loop', daemon=True)
        self._thread.start()

    def _run(self):
        asyncio.set_event_loop(self._loop)
        self._loop.create_task(self._reaper())
        self._loop.run_forever()

    def _submit(self, coro, timeout: float):
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    async def _reaper(self):
        """Ferme les sessions inactives."""
        while True:
            await asyncio.sleep(30)
            now = time.time()
            for sid, s in list(self._sessions.items()):
                if now - s.last > IDLE_TIMEOUT:
                    await self._aclose(s)
                    with self._lock:
                        self._sessions.pop(sid, None)

    # --- opérations asynchrones (exécutées dans la boucle dédiée) ---
    @staticmethod
    async def _aopen(config, host, port, tls, timeout):
        reader, writer, via_tor = await open_tcp(config, host, port, timeout, tls)
        banner = await read_stream(reader, 2.0, 8192)
        return reader, writer, via_tor, banner

    @staticmethod
    async def _asend(s: _Session, data: bytes, read_timeout: float):
        s.writer.write(data)
        await s.writer.drain()
        resp = await read_stream(s.reader, read_timeout, MAX_READ)
        return resp, s.reader.at_eof()

    @staticmethod
    async def _arecv(s: _Session, read_timeout: float):
        resp = await read_stream(s.reader, read_timeout, MAX_READ)
        return resp, s.reader.at_eof()

    @staticmethod
    async def _aclose(s: _Session):
        try:
            s.writer.close()
        except Exception:
            pass

    # --- API publique thread-safe ---
    def open(self, config: Dict, host: str, port: int, tls: bool = False,
             timeout: float = 8.0) -> Dict:
        with self._lock:
            if len(self._sessions) >= MAX_SESSIONS:
                return {'error': f'Trop de sessions ouvertes (max {MAX_SESSIONS}). '
                                 f'Fermez-en une avec « /exit ».'}
        try:
            reader, writer, via_tor, banner = self._submit(
                self._aopen(config, host, port, tls, timeout), timeout + 5)
        except Exception as e:
            return {'error': f'{type(e).__name__}'}
        sid = secrets.token_hex(8)
        s = _Session(sid, host, port, reader, writer, via_tor, tls)
        with self._lock:
            self._sessions[sid] = s
        return {'id': sid, 'host': host, 'port': port, 'via_tor': via_tor, 'tls': tls,
                'banner': _printable(banner), 'banner_len': len(banner)}

    def send(self, sid: str, data: bytes, read_timeout: float = 6.0) -> Dict:
        s = self._sessions.get(sid)
        if not s:
            return {'error': 'Session inconnue ou fermée.', 'closed': True}
        try:
            resp, eof = self._submit(self._asend(s, data, read_timeout), read_timeout + 5)
        except Exception as e:
            self._drop(sid)
            return {'error': f'{type(e).__name__}', 'closed': True}
        s.last = time.time()
        s.sent += len(data)
        s.recv += len(resp)
        if eof:
            self._drop(sid)
        return {'response': _printable(resp), 'response_len': len(resp),
                'response_hex': _hexdump(resp) if resp and not _is_text(resp) else '',
                'closed': eof}

    def recv(self, sid: str, read_timeout: float = 4.0) -> Dict:
        s = self._sessions.get(sid)
        if not s:
            return {'error': 'Session inconnue ou fermée.', 'closed': True}
        try:
            resp, eof = self._submit(self._arecv(s, read_timeout), read_timeout + 5)
        except Exception as e:
            self._drop(sid)
            return {'error': f'{type(e).__name__}', 'closed': True}
        s.last = time.time()
        s.recv += len(resp)
        if eof:
            self._drop(sid)
        return {'response': _printable(resp), 'response_len': len(resp),
                'response_hex': _hexdump(resp) if resp and not _is_text(resp) else '',
                'closed': eof}

    def close(self, sid: str) -> Dict:
        s = self._sessions.get(sid)
        if not s:
            return {'closed': True, 'message': 'Session déjà fermée.'}
        try:
            self._submit(self._aclose(s), 5)
        except Exception:
            pass
        self._drop(sid)
        return {'closed': True, 'message': 'Session fermée.',
                'sent': s.sent, 'recv': s.recv}

    def _drop(self, sid: str):
        with self._lock:
            self._sessions.pop(sid, None)

    def list(self) -> Dict:
        with self._lock:
            items = [{'id': s.id, 'host': s.host, 'port': s.port, 'via_tor': s.via_tor,
                      'tls': s.tls, 'sent': s.sent, 'recv': s.recv,
                      'idle': round(time.time() - s.last, 1)}
                     for s in self._sessions.values()]
        return {'sessions': items, 'count': len(items)}


# Singleton paresseux
_manager: Optional[PortSessionManager] = None
_manager_lock = threading.Lock()


def get_manager() -> PortSessionManager:
    global _manager
    if _manager is None:
        with _manager_lock:
            if _manager is None:
                _manager = PortSessionManager()
    return _manager
