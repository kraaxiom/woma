# utils/secure_http_client.py
"""
WOMA Secure HTTP Client - Anonymized HTTP client
Version: Production 1.0
"""

import asyncio
import aiohttp
import random
import time
from typing import Dict, Optional, Any, Tuple
from aiohttp_socks import ProxyConnector, ProxyType

from utils.http_client import HTTPClient
from utils.user_agent_generator import UserAgentGenerator
from utils.proxy_rotator import ProxyRotator
from core.anonymizer import Anonymizer
from utils.logger import get_logger

class SecureHTTPClient(HTTPClient):
    """
    Client HTTP sécurisé avec anonymisation complète
    """
    
    def __init__(self, config: Dict):
        super().__init__(config)
        self.config = config
        self.anonymizer = Anonymizer(config)
        self.ua_generator = UserAgentGenerator(config)
        self.proxy_rotator = ProxyRotator(config) if config.get('proxy', {}).get('enabled') else None
        self.logger = get_logger()
        
        # Rate limiting
        self.rate_limit = config.get('request', {}).get('rateLimit', 50)
        self.semaphore = asyncio.Semaphore(self.rate_limit)
        self.request_times = []
        
        # Jitter
        self.jitter_min = config.get('request', {}).get('jitter_min', 100)
        self.jitter_max = config.get('request', {}).get('jitter_max', 500)
        
    async def _get_session(self) -> aiohttp.ClientSession:
        """Obtient une session avec proxy et headers anonymisés"""
        
        # Créer le connector avec proxy si nécessaire
        connector = None
        if self.proxy_rotator and self.config['proxy']['enabled']:
            proxy = await self.proxy_rotator.get_proxy()
            if proxy:
                connector = ProxyConnector(
                    proxy_type=ProxyType.SOCKS5 if 'socks' in proxy else ProxyType.HTTP,
                    host=proxy.host,
                    port=proxy.port,
                    username=proxy.username,
                    password=proxy.password,
                    rdns=True
                )
        
        if not connector:
            connector = aiohttp.TCPConnector(ssl=False)
        
        # Headers anonymisés
        headers = self.anonymizer.get_headers()
        headers['User-Agent'] = self.ua_generator.get_random_ua()
        
        self.session = aiohttp.ClientSession(
            timeout=self.timeout,
            connector=connector,
            headers=headers
        )
        
        return self.session
    
    async def request(self, method: str, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """
        Effectue une requête avec rate limiting, jitter et anonymisation
        """
        async with self.semaphore:
            # Jitter aléatoire
            if self.config.get('request', {}).get('jitter', True):
                jitter = random.randint(self.jitter_min, self.jitter_max) / 1000
                await asyncio.sleep(jitter)
            
            # Rate limiting
            await self._apply_rate_limit()
            
            # Headers anonymisés
            headers = self.anonymizer.get_headers()
            if 'headers' in kwargs:
                headers.update(kwargs['headers'])
            kwargs['headers'] = headers
            
            # Ne pas suivre les redirections si configuré
            kwargs['allow_redirects'] = self.config.get('scan', {}).get('follow_redirects', True)
            
            # Timeout
            timeout = kwargs.pop('timeout', self.config['request']['timeout'])
            
            # Retry logic
            retries = self.config['request']['retry']
            last_error = None
            
            for attempt in range(retries):
                try:
                    # Rotation proxy si nécessaire
                    if self.proxy_rotator and attempt > 0:
                        await self._rotate_session()
                    
                    start_time = time.time()
                    result = await super().request(method, url, **kwargs)
                    elapsed = time.time() - start_time
                    
                    # Logger la requête anonymisée
                    self.logger.debug(f"{method} {url} - {result[1]} - {elapsed:.2f}s")
                    
                    self._update_rate_limit()
                    return result
                    
                except Exception as e:
                    last_error = e
                    if attempt < retries - 1:
                        wait = (2 ** attempt) * random.uniform(1, 2)
                        self.logger.warning(f"Request failed, retry {attempt + 1} in {wait:.1f}s")
                        await asyncio.sleep(wait)
            
            self.logger.error(f"All retries failed for {url}: {last_error}")
            raise last_error
    
    async def _apply_rate_limit(self):
        """Applique le rate limiting"""
        now = time.time()
        window_start = now - 60  # 60 secondes window
        
        # Nettoyer les anciennes requêtes
        self.request_times = [t for t in self.request_times if t > window_start]
        
        if len(self.request_times) >= self.rate_limit:
            sleep_time = 60 - (now - self.request_times[0])
            if sleep_time > 0:
                self.logger.debug(f"Rate limit reached, sleeping {sleep_time:.2f}s")
                await asyncio.sleep(sleep_time)
    
    def _update_rate_limit(self):
        """Met à jour le compteur de rate limiting"""
        self.request_times.append(time.time())
    
    async def _rotate_session(self):
        """Ferme et recrée la session avec un nouveau proxy"""
        await self.close()
        # Forcer la création d'une nouvelle session au prochain appel
        self.session = None
    
    async def get_with_spoof(self, url: str, spoof_ip: str = None, **kwargs) -> Tuple[str, int, Dict]:
        """
        GET request avec spoofing d'IP spécifique
        """
        if spoof_ip:
            kwargs['headers'] = kwargs.get('headers', {})
            kwargs['headers']['X-Forwarded-For'] = spoof_ip
            kwargs['headers']['X-Real-IP'] = spoof_ip
        return await self.get(url, **kwargs)
    
    async def post_with_spoof(self, url: str, data: Any = None, spoof_ip: str = None, **kwargs) -> Tuple[str, int, Dict]:
        """
        POST request avec spoofing d'IP spécifique
        """
        if spoof_ip:
            kwargs['headers'] = kwargs.get('headers', {})
            kwargs['headers']['X-Forwarded-For'] = spoof_ip
            kwargs['headers']['X-Real-IP'] = spoof_ip
        return await self.post(url, data, **kwargs)