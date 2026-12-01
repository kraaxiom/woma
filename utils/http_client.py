# utils/http_client.py
"""
WOMA HTTP Client - Base HTTP client
Version: Production 1.0
"""

import asyncio
import aiohttp
from typing import Dict, Optional, Any, Tuple
import json
import urllib.parse

from utils.logger import get_logger

class HTTPClient:
    """
    Client HTTP de base avec gestion d'erreurs
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.logger = get_logger()
        self.session = None
        self.timeout = aiohttp.ClientTimeout(
            total=config.get('request', {}).get('timeout', 30),
            connect=config.get('request', {}).get('connect_timeout', 10),
            sock_read=config.get('request', {}).get('sock_timeout', 30)
        )
        
    async def _get_session(self) -> aiohttp.ClientSession:
        """Obtient ou crée une session HTTP"""
        if not self.session or self.session.closed:
            self.session = aiohttp.ClientSession(
                timeout=self.timeout,
                connector=aiohttp.TCPConnector(ssl=False)
            )
        return self.session
    
    async def request(self, method: str, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """
        Effectue une requête HTTP
        """
        session = await self._get_session()
        
        # Paramètres par défaut
        kwargs.setdefault('allow_redirects', True)
        kwargs.setdefault('max_redirects', 10)
        
        # Headers par défaut
        headers = kwargs.get('headers', {})
        headers.setdefault('Accept', '*/*')
        headers.setdefault('Accept-Language', 'en-US,en;q=0.9')
        headers.setdefault('Connection', 'keep-alive')
        kwargs['headers'] = headers
        
        # Logger la requête
        self.logger.debug(f"{method} {url}")
        
        try:
            async with session.request(method, url, **kwargs) as response:
                text = await response.text()
                return text, response.status, dict(response.headers)
                
        except asyncio.TimeoutError:
            self.logger.error(f"Timeout on {url}")
            raise
        except Exception as e:
            self.logger.error(f"Request failed: {e}")
            raise
    
    async def get(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """GET request"""
        return await self.request('GET', url, **kwargs)
    
    async def post(self, url: str, data: Any = None, json_data: Dict = None, **kwargs) -> Tuple[str, int, Dict]:
        """POST request"""
        if json_data:
            kwargs['json'] = json_data
        elif data:
            kwargs['data'] = data
        return await self.request('POST', url, **kwargs)
    
    async def put(self, url: str, data: Any = None, **kwargs) -> Tuple[str, int, Dict]:
        """PUT request"""
        if data:
            kwargs['data'] = data
        return await self.request('PUT', url, **kwargs)
    
    async def delete(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """DELETE request"""
        return await self.request('DELETE', url, **kwargs)
    
    async def head(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """HEAD request"""
        return await self.request('HEAD', url, **kwargs)
    
    async def options(self, url: str, **kwargs) -> Tuple[str, int, Dict]:
        """OPTIONS request"""
        return await self.request('OPTIONS', url, **kwargs)
    
    async def close(self):
        """Ferme la session"""
        if self.session and not self.session.closed:
            await self.session.close()
    
    def build_url(self, base: str, params: Dict) -> str:
        """Construit une URL avec paramètres"""
        if params:
            query = urllib.parse.urlencode(params)
            return f"{base}?{query}"
        return base