# scanners/technology_detector.py
"""
WOMA Technology Detector - Wappalyzer-like detection
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
from urllib.parse import urlparse

from utils.logger import LoggerMixin
from config.paths import SIGNATURES_DIR
from core.exceptions import ScannerError

class TechnologyDetector(LoggerMixin):
    """
    Détecteur de technologies web (CMS, frameworks, librairies)
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.signatures = self._load_signatures()
        
    def _load_signatures(self) -> Dict:
        """
        Charge les signatures de technologies
        """
        sig_path = SIGNATURES_DIR / 'technologies.json'
        try:
            with open(sig_path, 'r') as f:
                return json.load(f)
        except:
            # Signatures par défaut
            return self._default_signatures()
    
    def _default_signatures(self) -> Dict:
        """Signatures de technologies par défaut"""
        return {
            'WordPress': {
                'headers': {'x-powered-by': 'wordpress'},
                'html': [r'wp-content', r'wp-includes', r'wp-json'],
                'cookies': ['wordpress_', 'wp-settings'],
                'url': [r'/wp-', r'/wp-admin'],
                'version': r'ver=([0-9.]+)'
            },
            'Drupal': {
                'headers': {'x-drupal-cache': '.*'},
                'html': [r'drupal', r'Drupal.settings'],
                'cookies': ['drupal'],
                'url': [r'/sites/', r'/modules/'],
                'version': r'Drupal ([0-9.]+)'
            },
            'Joomla': {
                'headers': {},
                'html': [r'joomla', r'Joomla'],
                'cookies': ['joomla'],
                'url': [r'/components/', r'/modules/'],
                'version': r'Joomla! ([0-9.]+)'
            },
            'Laravel': {
                'headers': {'x-powered-by': 'laravel'},
                'html': [r'csrf-token', r'laravel'],
                'cookies': ['laravel_session'],
                'url': [],
                'version': r'Laravel ([0-9.]+)'
            },
            'Django': {
                'headers': {'x-django': '.*'},
                'html': [r'csrfmiddlewaretoken'],
                'cookies': ['csrftoken', 'sessionid'],
                'url': [r'/admin/'],
                'version': r'Django ([0-9.]+)'
            },
            'Ruby on Rails': {
                'headers': {'x-powered-by': 'phusion|rails'},
                'html': [r'csrf-param'],
                'cookies': ['_session_id'],
                'url': [r'/assets/'],
                'version': r'Rails ([0-9.]+)'
            },
            'Express': {
                'headers': {'x-powered-by': 'express'},
                'html': [],
                'cookies': [],
                'url': [],
                'version': r'Express ([0-9.]+)'
            },
            'nginx': {
                'headers': {'server': 'nginx'},
                'html': [],
                'cookies': [],
                'url': [],
                'version': r'nginx/([0-9.]+)'
            },
            'Apache': {
                'headers': {'server': 'apache'},
                'html': [],
                'cookies': [],
                'url': [],
                'version': r'Apache/([0-9.]+)'
            },
            'jQuery': {
                'headers': {},
                'html': [r'jquery(?:-([0-9.]+))?\.js'],
                'cookies': [],
                'url': [],
                'version': r'jquery-([0-9.]+)'
            },
            'Bootstrap': {
                'headers': {},
                'html': [r'bootstrap(?:-([0-9.]+))?\.(?:css|js)'],
                'cookies': [],
                'url': [],
                'version': r'bootstrap-([0-9.]+)'
            }
        }
    
    async def detect(self, url: str, html: str, headers: Dict, cookies: Dict) -> List[Dict]:
        """
        Détecte les technologies utilisées
        """
        detected = []
        
        for tech_name, tech_sig in self.signatures.items():
            score = 0
            version = None
            evidence = []
            
            # Vérifier les en-têtes
            for header, pattern in tech_sig.get('headers', {}).items():
                if header in headers:
                    if re.search(pattern, headers[header], re.IGNORECASE):
                        score += 2
                        evidence.append(f"Header: {header}")
                        
                        # Extraire version des headers
                        if 'version' in tech_sig:
                            version_match = re.search(tech_sig['version'], headers[header])
                            if version_match:
                                version = version_match.group(1)
            
            # Vérifier le HTML
            for pattern in tech_sig.get('html', []):
                if re.search(pattern, html, re.IGNORECASE):
                    score += 1
                    evidence.append(f"HTML pattern: {pattern}")
                    
                    # Extraire version du HTML
                    if 'version' in tech_sig:
                        version_match = re.search(tech_sig['version'], html)
                        if version_match:
                            version = version_match.group(1)
            
            # Vérifier les cookies
            for cookie_pattern in tech_sig.get('cookies', []):
                for cookie_name in cookies:
                    if re.search(cookie_pattern, cookie_name, re.IGNORECASE):
                        score += 2
                        evidence.append(f"Cookie: {cookie_name}")
            
            # Vérifier l'URL
            parsed_url = urlparse(url)
            for url_pattern in tech_sig.get('url', []):
                if re.search(url_pattern, parsed_url.path, re.IGNORECASE):
                    score += 1
                    evidence.append(f"URL pattern: {url_pattern}")
            
            if score >= 2:
                detected.append({
                    'name': tech_name,
                    'version': version,
                    'confidence': min(score / 5, 1.0),
                    'evidence': evidence[:5]
                })
        
        return sorted(detected, key=lambda x: x['confidence'], reverse=True)
    
    async def detect_from_url(self, url: str) -> List[Dict]:
        """
        Détecte les technologies à partir d'une URL
        """
        from core.secure_http_client import SecureHTTPClient
        
        http = SecureHTTPClient(self.config)
        
        try:
            response, status, headers = await http.get(url)
            
            # Extraire les cookies des headers
            cookies = {}
            if 'set-cookie' in headers:
                cookie_str = headers['set-cookie']
                for part in cookie_str.split(';'):
                    if '=' in part:
                        name, value = part.split('=', 1)
                        cookies[name.strip()] = value.strip()
            
            return await self.detect(url, response, headers, cookies)
            
        except Exception as e:
            self.logger.debug(f"Error detecting technologies from {url}: {e}")
            return []
    
    def get_manual_verification(self, technologies: List[Dict]) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': "Vérification manuelle - Technologies détectées",
            'steps': [
                "1. Utiliser Wappalyzer extension navigateur",
                "2. Vérifier les en-têtes avec curl -I",
                "3. Inspecter le code source (F12)",
                "4. Chercher les fichiers spécifiques (/CHANGELOG.txt, /readme.html, etc.)"
            ],
            'technologies': technologies
        }