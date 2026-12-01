# utils/parser.py
"""
WOMA Parser - HTML, JSON, XML parsing utilities
Version: Production 1.0
"""

import re
import json
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Any, Union
from urllib.parse import urljoin, urlparse
import html

from bs4 import BeautifulSoup

from utils.logger import get_logger

logger = get_logger()

class Parser:
    """
    Parseur pour différents formats (HTML, JSON, XML)
    """
    
    @staticmethod
    def parse_html(html_content: str, base_url: str = None) -> Dict[str, Any]:
        """
        Parse le HTML et extrait les informations utiles
        """
        soup = BeautifulSoup(html_content, 'html.parser')
        result = {
            'title': None,
            'meta': {},
            'links': [],
            'forms': [],
            'scripts': [],
            'images': [],
            'comments': [],
            'text': soup.get_text(),
            'inputs': []
        }
        
        # Titre
        title_tag = soup.find('title')
        if title_tag:
            result['title'] = title_tag.get_text()
        
        # Meta tags
        for meta in soup.find_all('meta'):
            name = meta.get('name') or meta.get('property') or meta.get('http-equiv')
            content = meta.get('content')
            if name and content:
                result['meta'][name] = content
        
        # Liens
        for link in soup.find_all('a', href=True):
            href = link['href']
            if base_url and not href.startswith(('http://', 'https://', '//')):
                href = urljoin(base_url, href)
            result['links'].append({
                'url': href,
                'text': link.get_text().strip(),
                'title': link.get('title', '')
            })
        
        # Formulaires
        for form in soup.find_all('form'):
            form_data = {
                'action': form.get('action', ''),
                'method': form.get('method', 'GET').upper(),
                'enctype': form.get('enctype', 'application/x-www-form-urlencoded'),
                'fields': []
            }
            
            # Champs input
            for input_tag in form.find_all('input'):
                field = {
                    'type': input_tag.get('type', 'text'),
                    'name': input_tag.get('name', ''),
                    'value': input_tag.get('value', ''),
                    'required': 'required' in input_tag.attrs
                }
                if field['name']:
                    form_data['fields'].append(field)
            
            # Textarea
            for textarea in form.find_all('textarea'):
                form_data['fields'].append({
                    'type': 'textarea',
                    'name': textarea.get('name', ''),
                    'value': textarea.get_text(),
                    'required': 'required' in textarea.attrs
                })
            
            # Select
            for select in form.find_all('select'):
                options = []
                for option in select.find_all('option'):
                    options.append({
                        'value': option.get('value', ''),
                        'text': option.get_text()
                    })
                form_data['fields'].append({
                    'type': 'select',
                    'name': select.get('name', ''),
                    'options': options,
                    'required': 'required' in select.attrs
                })
            
            if form_data['fields']:
                result['forms'].append(form_data)
        
        # Scripts
        for script in soup.find_all('script'):
            src = script.get('src')
            if src:
                if base_url and not src.startswith(('http://', 'https://', '//')):
                    src = urljoin(base_url, src)
                result['scripts'].append({
                    'src': src,
                    'type': script.get('type', 'text/javascript'),
                    'content': script.string if script.string else ''
                })
        
        # Images
        for img in soup.find_all('img'):
            src = img.get('src')
            if src:
                if base_url and not src.startswith(('http://', 'https://', '//')):
                    src = urljoin(base_url, src)
                result['images'].append({
                    'src': src,
                    'alt': img.get('alt', '')
                })
        
        # Commentaires HTML
        comments = soup.find_all(string=lambda text: isinstance(text, str) and text.strip().startswith('<!--') and text.strip().endswith('-->'))
        for comment in comments:
            result['comments'].append(comment.strip())
        
        # Inputs hors formulaire
        for input_tag in soup.find_all('input', form=False):
            result['inputs'].append({
                'type': input_tag.get('type', 'text'),
                'name': input_tag.get('name', ''),
                'value': input_tag.get('value', '')
            })
        
        return result
    
    @staticmethod
    def parse_json(json_content: Union[str, bytes]) -> Optional[Dict]:
        """
        Parse du JSON
        """
        try:
            if isinstance(json_content, bytes):
                json_content = json_content.decode('utf-8')
            return json.loads(json_content)
        except Exception as e:
            logger.debug(f"JSON parse error: {e}")
            return None
    
    @staticmethod
    def parse_xml(xml_content: Union[str, bytes]) -> Optional[ET.Element]:
        """
        Parse du XML
        """
        try:
            if isinstance(xml_content, bytes):
                xml_content = xml_content.decode('utf-8')
            return ET.fromstring(xml_content)
        except Exception as e:
            logger.debug(f"XML parse error: {e}")
            return None
    
    @staticmethod
    def parse_url_params(url: str) -> Dict[str, List[str]]:
        """
        Parse les paramètres d'URL
        """
        from urllib.parse import parse_qs, urlparse
        parsed = urlparse(url)
        return parse_qs(parsed.query)
    
    @staticmethod
    def extract_emails(text: str) -> List[str]:
        """
        Extrait les adresses email du texte
        """
        pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        return re.findall(pattern, text)
    
    @staticmethod
    def extract_urls(text: str) -> List[str]:
        """
        Extrait les URLs du texte
        """
        pattern = r'https?://[^\s<>"\'{}|\\^`\[\]]+'
        return re.findall(pattern, text)
    
    @staticmethod
    def extract_ips(text: str) -> List[str]:
        """
        Extrait les adresses IP du texte
        """
        pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        return re.findall(pattern, text)
    
    @staticmethod
    def decode_html_entities(text: str) -> str:
        """
        Décode les entités HTML
        """
        return html.unescape(text)
    
    @staticmethod
    def strip_html_tags(text: str) -> str:
        """
        Supprime les balises HTML
        """
        return re.sub(r'<[^>]+>', '', text)