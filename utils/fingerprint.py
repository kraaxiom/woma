# utils/fingerprint.py
"""
WOMA Fingerprint - Server and framework fingerprinting
Version: Production 1.0
"""

import re
from typing import Dict, List, Optional, Tuple
import json

from utils.logger import get_logger
from config.paths import SIGNATURES_DIR

logger = get_logger()

class Fingerprinter:
    """
    Fingerprinting de serveurs et frameworks
    """
    
    def __init__(self):
        self.signatures = self._load_signatures()
        
    def _load_signatures(self) -> Dict:
        """
        Charge les signatures de fingerprint
        """
        sig_path = SIGNATURES_DIR / 'fingerprints.json'
        try:
            with open(sig_path, 'r') as f:
                return json.load(f)
        except:
            return self._default_signatures()
    
    def _default_signatures(self) -> Dict:
        """Signatures par défaut"""
        return {
            'servers': {
                'Apache': {
                    'headers': {'server': r'apache'},
                    'patterns': [r'Apache', r'httpd'],
                    'version': r'Apache/(\d+\.\d+(?:\.\d+)?)'
                },
                'Nginx': {
                    'headers': {'server': r'nginx'},
                    'patterns': [r'nginx'],
                    'version': r'nginx/(\d+\.\d+(?:\.\d+)?)'
                },
                'IIS': {
                    'headers': {'server': r'iis|microsoft-iis'},
                    'patterns': [r'IIS', r'Microsoft-IIS'],
                    'version': r'IIS/(\d+\.\d+)'
                },
                'Tomcat': {
                    'headers': {'server': r'apache-coyote'},
                    'patterns': [r'Tomcat', r'Apache-Coyote'],
                    'version': r'Tomcat[/\s](\d+\.\d+)'
                }
            },
            'frameworks': {
                'PHP': {
                    'headers': {'x-powered-by': r'php'},
                    'patterns': [r'\.php', r'PHPSESSID'],
                    'cookies': ['PHPSESSID']
                },
                'ASP.NET': {
                    'headers': {'x-powered-by': r'asp\.net'},
                    'patterns': [r'\.aspx?', r'__VIEWSTATE'],
                    'cookies': ['ASP.NET_SessionId']
                },
                'Django': {
                    'headers': {'x-django': r'.*'},
                    'patterns': [r'csrfmiddlewaretoken'],
                    'cookies': ['csrftoken', 'sessionid']
                },
                'Laravel': {
                    'headers': {'x-powered-by': r'laravel'},
                    'patterns': [r'laravel_session'],
                    'cookies': ['laravel_session']
                },
                'Ruby on Rails': {
                    'headers': {'x-powered-by': r'(?:phusion|rails)'},
                    'patterns': [r'csrf-param'],
                    'cookies': ['_session_id']
                },
                'Express': {
                    'headers': {'x-powered-by': r'express'},
                    'patterns': [],
                    'cookies': []
                }
            },
            'cms': {
                'WordPress': {
                    'patterns': [r'wp-content', r'wp-includes', r'wp-json'],
                    'cookies': ['wordpress_', 'wp-settings'],
                    'files': ['/wp-login.php', '/xmlrpc.php']
                },
                'Drupal': {
                    'patterns': [r'drupal', r'Drupal.settings'],
                    'cookies': ['drupal'],
                    'files': ['/CHANGELOG.txt', '/INSTALL.txt']
                },
                'Joomla': {
                    'patterns': [r'joomla'],
                    'cookies': ['joomla'],
                    'files': ['/administrator', '/components']
                },
                'Magento': {
                    'patterns': [r'magento'],
                    'cookies': ['mage-'],
                    'files': ['/skin', '/media']
                }
            }
        }
    
    def fingerprint_server(self, headers: Dict, response: str = '') -> List[Dict]:
        """
        Identifie le serveur web
        """
        results = []
        
        for server_name, sig in self.signatures.get('servers', {}).items():
            score = 0
            version = None
            evidence = []
            
            # Vérifier les en-têtes
            for header, pattern in sig.get('headers', {}).items():
                if header in headers:
                    if re.search(pattern, headers[header], re.IGNORECASE):
                        score += 3
                        evidence.append(f"Header {header}: {headers[header]}")
                        
                        # Extraire version
                        if 'version' in sig:
                            v_match = re.search(sig['version'], headers[header])
                            if v_match:
                                version = v_match.group(1)
            
            # Vérifier les patterns dans la réponse
            for pattern in sig.get('patterns', []):
                if re.search(pattern, response, re.IGNORECASE):
                    score += 1
                    evidence.append(f"Pattern: {pattern}")
                    
                    if not version and 'version' in sig:
                        v_match = re.search(sig['version'], response)
                        if v_match:
                            version = v_match.group(1)
            
            if score >= 2:
                results.append({
                    'name': server_name,
                    'type': 'server',
                    'version': version,
                    'confidence': min(score / 5, 1.0),
                    'evidence': evidence
                })
        
        return sorted(results, key=lambda x: x['confidence'], reverse=True)
    
    def fingerprint_framework(self, headers: Dict, response: str, cookies: Dict) -> List[Dict]:
        """
        Identifie le framework
        """
        results = []
        
        for framework_name, sig in self.signatures.get('frameworks', {}).items():
            score = 0
            version = None
            evidence = []
            
            # Vérifier les en-têtes
            for header, pattern in sig.get('headers', {}).items():
                if header in headers:
                    if re.search(pattern, headers[header], re.IGNORECASE):
                        score += 2
                        evidence.append(f"Header {header}: {headers[header]}")
            
            # Vérifier les patterns
            for pattern in sig.get('patterns', []):
                if re.search(pattern, response, re.IGNORECASE):
                    score += 1
                    evidence.append(f"Pattern: {pattern}")
            
            # Vérifier les cookies
            for cookie_pattern in sig.get('cookies', []):
                for cookie_name in cookies:
                    if re.search(cookie_pattern, cookie_name, re.IGNORECASE):
                        score += 2
                        evidence.append(f"Cookie: {cookie_name}")
            
            if score >= 2:
                results.append({
                    'name': framework_name,
                    'type': 'framework',
                    'confidence': min(score / 4, 1.0),
                    'evidence': evidence
                })
        
        return sorted(results, key=lambda x: x['confidence'], reverse=True)
    
    def fingerprint_cms(self, headers: Dict, response: str, cookies: Dict) -> List[Dict]:
        """
        Identifie le CMS
        """
        results = []
        
        for cms_name, sig in self.signatures.get('cms', {}).items():
            score = 0
            evidence = []
            
            # Vérifier les patterns
            for pattern in sig.get('patterns', []):
                if re.search(pattern, response, re.IGNORECASE):
                    score += 2
                    evidence.append(f"Pattern: {pattern}")
            
            # Vérifier les cookies
            for cookie_pattern in sig.get('cookies', []):
                for cookie_name in cookies:
                    if re.search(cookie_pattern, cookie_name, re.IGNORECASE):
                        score += 2
                        evidence.append(f"Cookie: {cookie_name}")
            
            if score >= 2:
                results.append({
                    'name': cms_name,
                    'type': 'cms',
                    'confidence': min(score / 4, 1.0),
                    'evidence': evidence
                })
        
        return sorted(results, key=lambda x: x['confidence'], reverse=True)
    
    def fingerprint_all(self, headers: Dict, response: str, cookies: Dict) -> Dict:
        """
        Fingerprinting complet
        """
        return {
            'servers': self.fingerprint_server(headers, response),
            'frameworks': self.fingerprint_framework(headers, response, cookies),
            'cms': self.fingerprint_cms(headers, response, cookies)
        }