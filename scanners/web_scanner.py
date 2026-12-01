# scanners/web_scanner.py
"""
WOMA Web Scanner - HTTP crawling and analysis
Version: Production 1.0
"""

import asyncio
import re
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Set, Optional
from collections import deque
from dataclasses import dataclass, field

from core.secure_http_client import SecureHTTPClient
from utils.logger import LoggerMixin
from core.exceptions import ScannerError

@dataclass
class Page:
    """Représentation d'une page web"""
    url: str
    status: int
    content_type: str
    content_length: int
    title: Optional[str] = None
    forms: List[Dict] = field(default_factory=list)
    links: List[str] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)
    inputs: List[Dict] = field(default_factory=list)

class WebScanner(LoggerMixin):
    """
    Scanner web avec crawling et analyse
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)
        self.visited: Set[str] = set()
        self.pages: List[Page] = []
        self.max_depth = config.get('scan', {}).get('max_depth', 3)
        self.max_pages = config.get('scan', {}).get('max_pages', 100)
        self.concurrent_requests = config.get('request', {}).get('threads', 10)
        self.semaphore = asyncio.Semaphore(self.concurrent_requests)
        
    async def crawl(self, start_url: str, same_domain_only: bool = True) -> List[Page]:
        """
        Explore le site à partir de l'URL de départ
        """
        self.logger.info(f"🔍 Crawling {start_url}")
        
        queue = deque([(start_url, 0)])
        base_domain = urlparse(start_url).netloc
        
        while queue and len(self.visited) < self.max_pages:
            url, depth = queue.popleft()
            
            if url in self.visited or depth > self.max_depth:
                continue
                
            async with self.semaphore:
                try:
                    page = await self._fetch_page(url)
                    self.visited.add(url)
                    self.pages.append(page)
                    
                    self.logger.debug(f"  Crawled {url} ({len(page.links)} links)")
                    
                    # Ajouter les nouveaux liens
                    for link in page.links:
                        if same_domain_only:
                            link_domain = urlparse(link).netloc
                            if link_domain and link_domain != base_domain:
                                continue
                        
                        if link not in self.visited:
                            queue.append((link, depth + 1))
                    
                except Exception as e:
                    self.logger.debug(f"Error crawling {url}: {e}")
        
        self.logger.info(f"✅ Crawled {len(self.pages)} pages")
        return self.pages
    
    async def _fetch_page(self, url: str) -> Page:
        """
        Récupère et analyse une page
        """
        response, status, headers = await self.http.get(url)
        
        # Extraire le titre
        title_match = re.search(r'<title>(.*?)</title>', response, re.IGNORECASE)
        title = title_match.group(1) if title_match else None
        
        # Extraire les liens
        links = re.findall(r'href=["\'](https?://[^"\']+|/[^"\']+)["\']', response, re.IGNORECASE)
        absolute_links = []
        for link in links:
            if link.startswith('http'):
                absolute_links.append(link)
            elif link.startswith('/'):
                absolute_links.append(urljoin(url, link))
        
        # Extraire les formulaires
        forms = self._extract_forms(response, url)
        
        # Extraire les scripts
        scripts = re.findall(r'src=["\']([^"\']+)["\']', response, re.IGNORECASE)
        absolute_scripts = []
        for script in scripts:
            if script.startswith('http'):
                absolute_scripts.append(script)
            elif script.startswith('/'):
                absolute_scripts.append(urljoin(url, script))
        
        # Extraire les champs input
        inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', response, re.IGNORECASE)
        input_list = [{'name': name} for name in inputs]
        
        return Page(
            url=url,
            status=status,
            content_type=headers.get('content-type', ''),
            content_length=len(response),
            title=title,
            forms=forms,
            links=absolute_links[:50],  # Limiter
            scripts=absolute_scripts[:50],
            inputs=input_list[:50]
        )
    
    def _extract_forms(self, html: str, base_url: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
        forms = []
        form_pattern = r'<form.*?</form>'
        
        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)
            
            action = action_match.group(1) if action_match else base_url
            if not action.startswith('http'):
                action = urljoin(base_url, action)
            
            # Extraire les champs
            fields = re.findall(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', form_html, re.IGNORECASE)
            
            forms.append({
                'action': action,
                'method': method_match.group(1).upper() if method_match else 'GET',
                'fields': [{'name': name} for name in fields]
            })
        
        return forms
    
    async def find_forms(self, start_url: str) -> List[Dict]:
        """Trouve tous les formulaires du site"""
        pages = await self.crawl(start_url)
        all_forms = []
        for page in pages:
            all_forms.extend(page.forms)
        return all_forms
    
    async def find_sensitive_pages(self, start_url: str) -> List[Page]:
        """Trouve les pages sensibles (admin, login, etc.)"""
        pages = await self.crawl(start_url)
        sensitive_keywords = ['admin', 'login', 'signin', 'auth', 'dashboard', 'config']
        return [p for p in pages if any(k in p.url.lower() for k in sensitive_keywords)]
    
    def get_manual_verification(self, page: Page) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {page.url}",
            'steps': [
                f"1. Ouvrir dans le navigateur: {page.url}",
                f"2. Titre: {page.title}",
                f"3. {len(page.forms)} formulaire(s) trouvé(s)",
                f"4. Inspecter le code source (F12)",
                "5. Vérifier les champs cachés et commentaires"
            ]
        }