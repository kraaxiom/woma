# utils/proxy_rotator.py
"""
WOMA Proxy Rotator - Automatic proxy rotation
Version: Production 1.0
"""

import asyncio
import random
import aiohttp
from typing import List, Dict, Optional
from dataclasses import dataclass
from datetime import datetime, timedelta

from utils.logger import get_logger

logger = get_logger()

@dataclass
class Proxy:
    """Représentation d'un proxy"""
    host: str
    port: int
    protocol: str  # http, https, socks4, socks5
    username: Optional[str] = None
    password: Optional[str] = None
    country: Optional[str] = None
    anonymity: Optional[str] = None  # transparent, anonymous, elite
    speed: Optional[float] = None
    last_used: Optional[datetime] = None
    failures: int = 0
    enabled: bool = True

class ProxyRotator:
    """
    Gestionnaire de proxies avec rotation automatique
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.proxies: List[Proxy] = []
        self.current_index = 0
        self.max_failures = config.get('proxy', {}).get('max_failures', 3)
        self.rotation_interval = config.get('proxy', {}).get('rotation_interval', 60)  # secondes
        self.test_url = config.get('proxy', {}).get('test_url', 'http://httpbin.org/ip')
        self.test_timeout = config.get('request', {}).get('timeout', 10)
        
        # Charger les proxies depuis la config
        self._load_proxies()
    
    def _load_proxies(self):
        """Charge les proxies depuis la configuration"""
        proxy_list = self.config.get('proxy', {}).get('list', [])
        for p in proxy_list:
            proxy = Proxy(
                host=p.get('host'),
                port=p.get('port'),
                protocol=p.get('protocol', 'http'),
                username=p.get('username'),
                password=p.get('password'),
                country=p.get('country'),
                anonymity=p.get('anonymity')
            )
            self.proxies.append(proxy)
        
        logger.info(f"Loaded {len(self.proxies)} proxies")
    
    async def test_proxy(self, proxy: Proxy) -> bool:
        """
        Teste un proxy
        """
        if not proxy.enabled:
            return False
        
        connector = None
        if proxy.protocol.startswith('socks'):
            from aiohttp_socks import ProxyConnector, ProxyType
            proxy_type = ProxyType.SOCKS5 if '5' in proxy.protocol else ProxyType.SOCKS4
            connector = ProxyConnector(
                proxy_type=proxy_type,
                host=proxy.host,
                port=proxy.port,
                username=proxy.username,
                password=proxy.password,
                rdns=True
            )
        else:
            proxy_url = f"{proxy.protocol}://{proxy.host}:{proxy.port}"
            if proxy.username and proxy.password:
                proxy_url = f"{proxy.protocol}://{proxy.username}:{proxy.password}@{proxy.host}:{proxy.port}"
            connector = aiohttp.TCPConnector()
        
        try:
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(self.test_url, timeout=self.test_timeout) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        logger.debug(f"Proxy {proxy.host}:{proxy.port} OK - IP: {data.get('origin')}")
                        proxy.failures = 0
                        proxy.speed = 1.0  # TODO: mesurer vitesse
                        return True
        except Exception as e:
            logger.debug(f"Proxy {proxy.host}:{proxy.port} failed: {e}")
            proxy.failures += 1
            if proxy.failures >= self.max_failures:
                proxy.enabled = False
                logger.warning(f"Proxy {proxy.host}:{proxy.port} disabled after {proxy.failures} failures")
        
        return False
    
    async def test_all_proxies(self):
        """Teste tous les proxies"""
        tasks = [self.test_proxy(p) for p in self.proxies]
        results = await asyncio.gather(*tasks)
        active = sum(1 for r in results if r)
        logger.info(f"Proxy test complete: {active}/{len(self.proxies)} active")
    
    async def get_proxy(self) -> Optional[Proxy]:
        """
        Retourne le prochain proxy disponible
        """
        if not self.proxies:
            return None
        
        # Rotation simple
        for _ in range(len(self.proxies)):
            proxy = self.proxies[self.current_index]
            self.current_index = (self.current_index + 1) % len(self.proxies)
            
            if proxy.enabled:
                # Vérifier si le proxy a été utilisé récemment
                if proxy.last_used:
                    elapsed = (datetime.now() - proxy.last_used).seconds
                    if elapsed < self.rotation_interval:
                        continue
                
                # Tester le proxy
                if await self.test_proxy(proxy):
                    proxy.last_used = datetime.now()
                    return proxy
        
        return None
    
    async def get_proxy_round_robin(self) -> Optional[Proxy]:
        """
        Retourne le prochain proxy (round-robin)
        """
        if not self.proxies:
            return None
        
        start = self.current_index
        while True:
            proxy = self.proxies[self.current_index]
            self.current_index = (self.current_index + 1) % len(self.proxies)
            
            if proxy.enabled:
                return proxy
            
            if self.current_index == start:
                break
        
        return None
    
    async def get_random_proxy(self) -> Optional[Proxy]:
        """
        Retourne un proxy aléatoire
        """
        enabled = [p for p in self.proxies if p.enabled]
        if enabled:
            return random.choice(enabled)
        return None
    
    async def get_best_proxy(self) -> Optional[Proxy]:
        """
        Retourne le meilleur proxy (plus rapide)
        """
        enabled = [p for p in self.proxies if p.enabled and p.speed]
        if enabled:
            return min(enabled, key=lambda p: p.speed)
        return await self.get_random_proxy()
    
    def add_proxy(self, proxy: Proxy):
        """
        Ajoute un proxy à la liste
        """
        self.proxies.append(proxy)
        logger.info(f"Added proxy {proxy.host}:{proxy.port}")
    
    def remove_proxy(self, host: str, port: int):
        """
        Supprime un proxy de la liste
        """
        self.proxies = [p for p in self.proxies if not (p.host == host and p.port == port)]
        logger.info(f"Removed proxy {host}:{port}")