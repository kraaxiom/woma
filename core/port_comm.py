# core/port_comm.py
"""
WOMA — Communication avec un port ouvert (banner grab + échange).

Permet, depuis le terminal, de dialoguer avec un service sur un port ouvert :
- récupérer la bannière renvoyée à la connexion (SSH, FTP, SMTP, Redis…) ;
- envoyer une sonde (ligne de commande protocolaire ou requête HTTP) et lire
  la réponse ;
- le tout en **TLS** optionnel et, si l'anonymat est actif, **via Tor** (SOCKS),
  pour ne pas exposer l'IP réelle.

Non destructif par défaut : on lit la bannière et, au plus, on envoie la sonde
explicitement demandée par l'auditeur.
"""

import asyncio
import ssl
from typing import Dict, Optional, Tuple


def _printable(data: bytes, limit: int = 4096) -> str:
    """Rend un extrait lisible : texte si imprimable, sinon indication binaire."""
    if not data:
        return ''
    chunk = data[:limit]
    try:
        text = chunk.decode('utf-8', errors='replace')
    except Exception:
        text = chunk.decode('latin-1', errors='replace')
    return text


def _hexdump(data: bytes, limit: int = 256) -> str:
    """Petit hexdump (pour les réponses binaires)."""
    out = []
    for i in range(0, min(len(data), limit), 16):
        row = data[i:i + 16]
        hexa = ' '.join(f'{b:02x}' for b in row)
        asci = ''.join(chr(b) if 32 <= b < 127 else '.' for b in row)
        out.append(f'{i:04x}  {hexa:<47}  {asci}')
    return '\n'.join(out)


def proxy_url_from(config: Dict) -> Optional[str]:
    """URL du proxy SOCKS si l'anonymat est actif (sinon None)."""
    px = (config or {}).get('proxy', {}) or {}
    if not px.get('enabled', False):
        return None
    url = px.get('socks', '') or ''
    return url if url.startswith(('socks5://', 'socks4://')) else None


def ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def open_tcp(config: Dict, host: str, port: int, timeout: float, tls: bool
                   ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, bool]:
    """Ouvre une connexion TCP (via Tor/SOCKS si l'anonymat est actif, sinon
    directe). Renvoie (reader, writer, via_tor). Fonction partagée par le mode
    one-shot et le mode session persistante."""
    purl = proxy_url_from(config)
    ctx = ssl_ctx() if tls else None
    server_hostname = host if tls else None
    if purl:
        # TCP brut à travers le proxy SOCKS (Tor) : pas de fuite d'IP/DNS.
        from python_socks.async_.asyncio import Proxy
        proxy = Proxy.from_url(purl)
        sock = await asyncio.wait_for(
            proxy.connect(dest_host=host, dest_port=port), timeout=timeout)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(sock=sock, ssl=ctx, server_hostname=server_hostname),
            timeout=timeout)
        return reader, writer, True
    # Connexion directe (IP réelle visible de la cible)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=server_hostname),
        timeout=timeout)
    return reader, writer, False


async def read_stream(reader: asyncio.StreamReader, timeout: float, max_bytes: int) -> bytes:
    """Lit jusqu'à `timeout` secondes d'inactivité ou `max_bytes`."""
    data = b''
    try:
        while len(data) < max_bytes:
            chunk = await asyncio.wait_for(reader.read(2048), timeout=timeout)
            if not chunk:
                break
            data += chunk
            timeout = min(timeout, 1.2)
    except asyncio.TimeoutError:
        pass
    return data


class PortCommunicator:
    def __init__(self, config: Dict):
        self.config = config

    async def _open(self, host: str, port: int, timeout: float, tls: bool
                    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, bool]:
        return await open_tcp(self.config, host, port, timeout, tls)

    @staticmethod
    async def _read(reader: asyncio.StreamReader, timeout: float, max_bytes: int) -> bytes:
        return await read_stream(reader, timeout, max_bytes)

    async def probe(self, host: str, port: int, send: Optional[bytes] = None,
                    timeout: float = 8.0, tls: bool = False, max_bytes: int = 8192) -> Dict:
        """Se connecte au port, lit la bannière, envoie `send` si fourni, lit la réponse."""
        writer = None
        try:
            reader, writer, via_tor = await self._open(host, port, timeout, tls)
        except Exception as e:
            return {'connected': False, 'error': f'{type(e).__name__}', 'via_tor': False}

        try:
            # Bannière éventuelle envoyée spontanément par le service (SSH/FTP/SMTP…)
            banner = await self._read(reader, timeout=2.0, max_bytes=max_bytes)
            response = b''
            if send:
                writer.write(send)
                await writer.drain()
                response = await self._read(reader, timeout=timeout, max_bytes=max_bytes)
            return {
                'connected': True,
                'via_tor': via_tor,
                'tls': tls,
                'bytes_sent': len(send) if send else 0,
                'banner': _printable(banner),
                'banner_len': len(banner),
                'response': _printable(response),
                'response_len': len(response),
                'response_hex': _hexdump(response) if response and not _is_text(response) else '',
            }
        except Exception as e:
            return {'connected': True, 'via_tor': via_tor, 'error': f'{type(e).__name__}'}
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


def _is_text(data: bytes) -> bool:
    """Heuristique : le contenu est-il majoritairement du texte imprimable ?"""
    if not data:
        return True
    sample = data[:512]
    printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b < 127)
    return printable / len(sample) > 0.85


def build_http_probe(host: str, method: str = 'HEAD', path: str = '/') -> bytes:
    """Construit une requête HTTP simple (HTTP/1.0 pour fermer après la réponse)."""
    return (f"{method} {path} HTTP/1.0\r\nHost: {host}\r\n"
            f"User-Agent: WOMA\r\nConnection: close\r\n\r\n").encode()


def decode_send(raw: str) -> bytes:
    """Interprète la chaîne `--send` du terminal : `_` → espace, `\\r`/`\\n` → CR/LF.
    (Le terminal ne gère pas les guillemets ; cette convention permet d'écrire une
    sonde avec espaces et sauts de ligne.)"""
    if raw is None:
        return b''
    s = raw.replace('\\r', '\r').replace('\\n', '\n').replace('_', ' ')
    return s.encode()
