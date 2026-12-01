# core/secure_http_client.py
"""
WOMA Secure HTTP Client - Client HTTP sécurisé avec anonymisation
"""

import asyncio
import random
import socket
import ssl
from typing import Dict, Optional, Tuple, Any
from urllib.parse import urlparse
import aiohttp
from aiohttp_socks import ProxyConnector, ProxyType

from core.anonymizer import Anonymizer
from utils.logger import get_logger


class AnonymityError(Exception):
    """Levée quand l'anonymat ne peut PAS être garanti (proxy injoignable en mode fail-closed)."""


class SecureHTTPClient:
    """
    Client HTTP sécurisé qui garantit qu'aucune information réelle
    de la machine hôte n'est divulguée au serveur distant.
    """

    def __init__(self, config: Dict):
        self.config = config
        self.anonymizer = Anonymizer(config)
        self.logger = get_logger()
        self.session = None
        self.semaphore = asyncio.Semaphore(config.get('request', {}).get('rate_limit', 10))
        self._real_host_info = self.anonymizer.get_real_info()
        self.proxy_active = False          # True si le trafic sort réellement par un proxy
        self._proxy_endpoint = None        # (type, host, port) résolu
        self._load_scan_auth()

    # Ports Tor courants à sonder automatiquement (service tor / Tor Browser)
    _TOR_PORTS = [9050, 9150]

    # ------------------------------------------------------------------ #
    #  Session d'audit authentifié (zones protégées par connexion)
    # ------------------------------------------------------------------ #
    def _load_scan_auth(self) -> None:
        """Prépare la session d'audit depuis la config (bloc scan_auth).

        Sécurité/anonymat : les éléments d'authentification (cookie fourni,
        en-têtes) ne seront envoyés QU'À l'hôte audité (scope_host) — jamais à
        un autre domaine — et ne sont jamais journalisés ni mis dans un rapport.
        Désactivé par défaut : comportement anonyme inchangé."""
        sa = self.config.get('scan_auth', {}) or {}
        self._auth_enabled = bool(sa.get('enabled', False))
        self._auth_keep_jar = bool(sa.get('keep_jar', False))
        self._auth_cookies = (sa.get('cookies', '') or '').strip()
        hdrs = sa.get('headers', {}) or {}
        # N'accepte que des en-têtes « nom: valeur » propres (pas d'injection CRLF)
        self._auth_headers = {
            str(k): str(v) for k, v in hdrs.items()
            if k and '\n' not in str(k) and '\r' not in str(k)
            and '\n' not in str(v) and '\r' not in str(v)
        }
        self._auth_scope = self._host_only(sa.get('scope_host', '') or '')

    @staticmethod
    def _host_only(host: str) -> str:
        """'exemple.ci:3000' / 'https://exemple.ci/x' → 'exemple.ci' (minuscule)."""
        host = (host or '').strip().lower()
        if '://' in host:
            host = urlparse(host).netloc
        if '@' in host:
            host = host.split('@', 1)[1]
        if host.startswith('['):           # IPv6 littéral
            return host[1:host.find(']')] if ']' in host else host
        return host.split(':', 1)[0]

    def set_scan_auth(self, scope_host: str = '', cookies: str = '',
                      headers: Optional[Dict] = None, keep_jar: bool = False,
                      enabled: bool = True) -> None:
        """Définit (ou met à jour) la session d'audit à chaud, puis force la
        recréation de la session HTTP pour appliquer le bon cookie jar."""
        self.config.setdefault('scan_auth', {}).update({
            'enabled': enabled, 'scope_host': scope_host, 'cookies': cookies,
            'headers': headers or {}, 'keep_jar': keep_jar,
        })
        self._load_scan_auth()
        self.session = None   # sera recréée avec le cookie jar adapté

    def _in_scope(self, url: str) -> bool:
        """Vrai si l'URL vise l'hôte audité (ou un sous-domaine). Si aucun
        scope_host n'est défini, on n'injecte rien (prudence : jamais de fuite)."""
        if not self._auth_scope:
            return False
        host = self._host_only(urlparse(url).netloc)
        return host == self._auth_scope or host.endswith('.' + self._auth_scope)

    def _auth_headers_for(self, url: str) -> Dict[str, str]:
        """En-têtes d'authentification à ajouter pour CETTE URL (vide si hors scope)."""
        if not self._auth_enabled or not self._in_scope(url):
            return {}
        extra = dict(self._auth_headers)
        # En mode « jar », les cookies de session viennent du cookie jar (login) ;
        # on n'ajoute un en-tête Cookie statique qu'en mode sans jar.
        if self._auth_cookies and not self._auth_keep_jar:
            extra['Cookie'] = self._auth_cookies
        return extra

    def _resolve_proxy(self):
        """Retourne (ProxyType, host, port, url) depuis la config, ou None.
        Pour un proxy Tor local, auto-détecte le port qui écoute (9050 service, 9150 Tor Browser)."""
        px = self.config.get('proxy', {})
        if not px.get('enabled', False):
            return None
        proxy_url = px.get('socks', '') or px.get('http', '') or px.get('https', '')
        if not proxy_url:
            return None
        from urllib.parse import urlparse
        parsed = urlparse(proxy_url)
        if not parsed.hostname or not parsed.port:
            return None
        if 'socks5' in proxy_url:
            ptype = ProxyType.SOCKS5
        elif 'socks4' in proxy_url:
            ptype = ProxyType.SOCKS4
        else:
            ptype = ProxyType.HTTP

        host, port = parsed.hostname, parsed.port
        # Auto-détection Tor : si le port configuré est injoignable en local,
        # essayer les autres ports Tor connus (Tor Browser=9150 vs service=9050).
        is_local = host in ('127.0.0.1', 'localhost', '::1')
        if is_local and ptype == ProxyType.SOCKS5 and not self._proxy_reachable(host, port, 1.5):
            for alt in self._TOR_PORTS:
                if alt != port and self._proxy_reachable(host, alt, 1.5):
                    self.logger.info(f"🧅 Tor auto-détecté sur le port {alt} (config: {port})")
                    port = alt
                    proxy_url = f"socks5://{host}:{port}"
                    break
        return (ptype, host, port, proxy_url)

    def _proxy_reachable(self, host: str, port: int, timeout: float = 3.0) -> bool:
        """Teste rapidement si le proxy (Tor…) écoute réellement."""
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except Exception:
            return False

    async def _create_connector(self) -> aiohttp.TCPConnector:
        """
        Crée le connector. Politique d'anonymat :
        - proxy activé + joignable → tout passe par le proxy (anonymisé) ;
        - proxy activé + injoignable + fail_closed → ERREUR (on ne fuite jamais l'IP) ;
        - proxy activé + injoignable sans fail_closed → avertissement fort + direct ;
        - proxy désactivé → direct (avertissement : NON anonyme).
        """
        px = self.config.get('proxy', {})
        resolved = self._resolve_proxy()
        fail_closed = px.get('fail_closed', True)

        if px.get('enabled', False):
            if resolved is None:
                msg = ("Proxy activé mais aucune URL valide (proxy.socks/http). "
                       "Configurez Tor (socks5://127.0.0.1:9050) ou désactivez proxy.enabled.")
                if fail_closed:
                    raise AnonymityError(msg)
                self.logger.warning(f"⚠️ ANONYMAT NON GARANTI : {msg}")
            else:
                ptype, host, port, url = resolved
                if self._proxy_reachable(host, port):
                    self.proxy_active = True
                    self._proxy_endpoint = (ptype.name, host, port)
                    self.logger.info(f"✅ Trafic anonymisé via {ptype.name}://{host}:{port}")
                    return ProxyConnector(
                        proxy_type=ptype, host=host, port=port,
                        rdns=True,  # résolution DNS côté proxy (pas de fuite DNS)
                        ssl=self._create_ssl_context()
                    )
                msg = (f"Proxy {ptype.name}://{host}:{port} INJOIGNABLE. "
                       f"Lancez Tor/le proxy, ou désactivez proxy.enabled.")
                if fail_closed:
                    raise AnonymityError(msg)
                self.logger.warning(f"⚠️ ANONYMAT NON GARANTI (fail-closed off) : {msg}")
        else:
            self.logger.warning("⚠️ Proxy désactivé — vos requêtes NE SONT PAS anonymes (IP réelle exposée).")

        self.proxy_active = False
        return aiohttp.TCPConnector(
            ssl=self._create_ssl_context(),
            ttl_dns_cache=300,
            force_close=True,
            enable_cleanup_closed=True
        )

    def _create_ssl_context(self) -> ssl.SSLContext:
        """Crée un contexte SSL avec vérification désactivée pour les tests"""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    async def _get_session(self) -> aiohttp.ClientSession:
        """Obtient ou crée une session HTTP sécurisée"""
        if not self.session or self.session.closed:
            connector = await self._create_connector()
            headers = self.anonymizer.get_headers()
            timeout = aiohttp.ClientTimeout(
                total=self.config.get('request', {}).get('timeout', 10),
                connect=self.config.get('request', {}).get('timeout', 10),
                sock_read=self.config.get('request', {}).get('timeout', 10)
            )
            # Cookie jar : par défaut DummyCookieJar (aucun cookie mémorisé →
            # anonymat). En audit authentifié avec connexion par formulaire
            # (keep_jar), on utilise un vrai cookie jar pour conserver la
            # session renvoyée par la cible (cookies scellés par domaine aiohttp).
            if self._auth_enabled and self._auth_keep_jar:
                # unsafe=True : accepte aussi les cookies des cibles en adresse IP
                # ou hôte interne (applications d'entreprise auditées). Les cookies
                # restent scellés par domaine et ne sont envoyés qu'à l'hôte audité.
                cookie_jar = aiohttp.CookieJar(unsafe=True)
            else:
                cookie_jar = aiohttp.DummyCookieJar()
            self.session = aiohttp.ClientSession(
                connector=connector,
                headers=headers,
                timeout=timeout,
                cookie_jar=cookie_jar
            )
        return self.session

    async def request(self, method: str, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """
        Effectue une requête sécurisée avec anonymisation complète,
        rate limiting et jitter anti-détection.
        """
        async with self.semaphore:
            if self.config.get('request', {}).get('jitter', False):
                jitter_min = self.config['request'].get('jitter_min', 100)
                jitter_max = self.config['request'].get('jitter_max', 500)
                await asyncio.sleep(random.randint(jitter_min, jitter_max) / 1000)

            headers = self.anonymizer.get_headers()
            if 'headers' in kwargs:
                headers.update(kwargs['headers'])
            # Session d'audit authentifié : uniquement vers l'hôte audité
            headers.update(self._auth_headers_for(url))
            kwargs['headers'] = headers

            retries = self.config.get('request', {}).get('retry', 3)
            last_error = None

            for attempt in range(retries):
                try:
                    session = await self._get_session()
                    async with session.request(method, url, **kwargs) as response:
                        text = await response.text(errors='replace')
                        return text, response.status, dict(response.headers)

                except asyncio.TimeoutError as e:
                    last_error = e
                    self.logger.debug(f"Timeout {url} (essai {attempt+1}/{retries})")
                except aiohttp.ClientError as e:
                    last_error = e
                    self.logger.debug(f"ClientError {url}: {e}")
                except Exception as e:
                    last_error = e
                    self.logger.debug(f"Erreur {url}: {e}")

                if attempt < retries - 1:
                    await asyncio.sleep((2 ** attempt) * random.uniform(0.5, 1.5))

            raise last_error or Exception(f"All retries failed for {url}")

    async def request_bytes(self, method: str, url: str, **kwargs) -> Tuple[bytes, int, Dict]:
        """Comme request() mais renvoie le corps BRUT (bytes) — pour les binaires (.git, images…),
        en passant par le MÊME connector (donc le proxy) pour ne pas fuiter l'IP."""
        async with self.semaphore:
            headers = self.anonymizer.get_headers()
            if 'headers' in kwargs:
                headers.update(kwargs.pop('headers'))
            headers.update(self._auth_headers_for(url))
            kwargs['headers'] = headers
            retries = self.config.get('request', {}).get('retry', 3)
            last_error = None
            for attempt in range(retries):
                try:
                    session = await self._get_session()
                    async with session.request(method, url, **kwargs) as response:
                        data = await response.read()
                        return data, response.status, dict(response.headers)
                except Exception as e:
                    last_error = e
                    if attempt < retries - 1:
                        await asyncio.sleep((2 ** attempt) * random.uniform(0.3, 1.0))
            raise last_error or Exception(f"All retries failed for {url}")

    async def get_bytes(self, url: str, **kwargs) -> Tuple[bytes, int, Dict]:
        """GET binaire sécurisé (via proxy)."""
        return await self.request_bytes('GET', url, **kwargs)

    async def verify_anonymity(self) -> Dict:
        """
        Vérifie concrètement que l'IP vue par l'extérieur N'EST PAS l'IP réelle.
        Interroge un service d'écho d'IP à travers le client (donc via proxy si actif).
        """
        real_ip = self._real_host_info.get('real_ip', '')
        echo_urls = ['https://api.ipify.org', 'https://ifconfig.me/ip', 'https://icanhazip.com']
        exit_ip = None
        for u in echo_urls:
            try:
                text, status, _ = await self.request('GET', u)
                if status == 200 and text.strip():
                    exit_ip = text.strip().split('\n')[0]
                    break
            except Exception:
                continue
        anonymized = bool(exit_ip) and (exit_ip != real_ip) and self.proxy_active
        return {
            'anonymized': anonymized,
            'proxy_active': self.proxy_active,
            'proxy_endpoint': self._proxy_endpoint,
            'exit_ip': exit_ip,
            'real_ip': real_ip,
            'reason': ('Trafic sortant via proxy, IP masquée' if anonymized
                       else 'IP réelle exposée' if not self.proxy_active
                       else 'Impossible de confirmer l\'IP de sortie'),
        }

    async def get(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """GET request sécurisée"""
        return await self.request('GET', url, **kwargs)

    async def post(self, url: str, data=None, **kwargs) -> Tuple[str, int, Dict]:
        """POST request sécurisée"""
        return await self.request('POST', url, data=data, **kwargs)

    async def put(self, url: str, data=None, **kwargs) -> Tuple[str, int, Dict]:
        """PUT request sécurisée"""
        return await self.request('PUT', url, data=data, **kwargs)

    async def delete(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """DELETE request sécurisée"""
        return await self.request('DELETE', url, **kwargs)

    async def head(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """HEAD request sécurisée"""
        return await self.request('HEAD', url, **kwargs)

    async def options(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """OPTIONS request sécurisée"""
        return await self.request('OPTIONS', url, **kwargs)

    async def close(self):
        """Ferme proprement la session"""
        if self.session and not self.session.closed:
            await self.session.close()

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
