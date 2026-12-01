# utils/helpers.py
"""
WOMA Helpers - Various helper functions
Version: Production 1.0
"""

import re
import hashlib
import random
import string
import time
from typing import Any, Dict, List, Optional, Union
from datetime import datetime, timedelta
import ipaddress
from urllib.parse import urlparse

from utils.logger import get_logger

logger = get_logger()

class Helpers:
    """Collection de fonctions d'aide"""
    
    @staticmethod
    def generate_random_string(length: int = 10, charset: str = None) -> str:
        """
        Génère une chaîne aléatoire
        """
        if charset is None:
            charset = string.ascii_letters + string.digits
        return ''.join(random.choice(charset) for _ in range(length))
    
    @staticmethod
    def generate_random_id(prefix: str = '', length: int = 8) -> str:
        """
        Génère un ID aléatoire
        """
        suffix = hashlib.md5(str(time.time()).encode()).hexdigest()[:length]
        return f"{prefix}{suffix}"
    
    @staticmethod
    def hash_string(text: str, algorithm: str = 'md5') -> str:
        """
        Hash une chaîne
        """
        if algorithm == 'md5':
            return hashlib.md5(text.encode()).hexdigest()
        elif algorithm == 'sha1':
            return hashlib.sha1(text.encode()).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(text.encode()).hexdigest()
        elif algorithm == 'sha512':
            return hashlib.sha512(text.encode()).hexdigest()
        else:
            raise ValueError(f"Unknown algorithm: {algorithm}")
    
    @staticmethod
    def base64_encode(text: str) -> str:
        """
        Encode en base64
        """
        import base64
        return base64.b64encode(text.encode()).decode()
    
    @staticmethod
    def base64_decode(text: str) -> str:
        """
        Décode du base64
        """
        import base64
        try:
            return base64.b64decode(text).decode()
        except:
            return text
    
    @staticmethod
    def url_encode(text: str) -> str:
        """
        Encode pour URL
        """
        from urllib.parse import quote
        return quote(text)
    
    @staticmethod
    def url_decode(text: str) -> str:
        """
        Décode d'URL
        """
        from urllib.parse import unquote
        return unquote(text)
    
    @staticmethod
    def is_valid_ip(ip: str) -> bool:
        """
        Vérifie si une IP est valide
        """
        try:
            ipaddress.ip_address(ip)
            return True
        except:
            return False
    
    @staticmethod
    def is_valid_domain(domain: str) -> bool:
        """
        Vérifie si un domaine est valide
        """
        pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain))
    
    @staticmethod
    def is_valid_url(url: str) -> bool:
        """
        Vérifie si une URL est valide
        """
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except:
            return False
    
    @staticmethod
    def extract_domain(url: str) -> str:
        """
        Extrait le domaine d'une URL
        """
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        if ':' in domain:
            domain = domain.split(':')[0]
        return domain
    
    @staticmethod
    def get_timestamp() -> int:
        """
        Retourne le timestamp actuel
        """
        return int(time.time())
    
    @staticmethod
    def datetime_from_timestamp(timestamp: int) -> str:
        """
        Convertit un timestamp en date
        """
        return datetime.fromtimestamp(timestamp).isoformat()
    
    @staticmethod
    def time_ago(timestamp: int) -> str:
        """
        Retourne le temps écoulé depuis un timestamp
        """
        diff = time.time() - timestamp
        
        if diff < 60:
            return f"{int(diff)} seconds ago"
        elif diff < 3600:
            return f"{int(diff / 60)} minutes ago"
        elif diff < 86400:
            return f"{int(diff / 3600)} hours ago"
        else:
            return f"{int(diff / 86400)} days ago"
    
    @staticmethod
    def chunk_list(lst: List, chunk_size: int) -> List[List]:
        """
        Divise une liste en chunks
        """
        return [lst[i:i + chunk_size] for i in range(0, len(lst), chunk_size)]
    
    @staticmethod
    def merge_dicts(dict1: Dict, dict2: Dict) -> Dict:
        """
        Fusionne deux dictionnaires récursivement
        """
        result = dict1.copy()
        for key, value in dict2.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = Helpers.merge_dicts(result[key], value)
            else:
                result[key] = value
        return result
    
    @staticmethod
    def safe_get(data: Dict, path: str, default: Any = None) -> Any:
        """
        Accès sécurisé à une valeur dans un dictionnaire
        """
        keys = path.split('.')
        value = data
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return default
        return value if value is not None else default
    
    @staticmethod
    def format_size(size_bytes: int) -> str:
        """
        Formate une taille en bytes
        """
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.1f} PB"
    
    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """
        Nettoie un nom de fichier
        """
        # Remplacer les caractères dangereux
        filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
        # Limiter la longueur
        if len(filename) > 255:
            name, ext = filename.rsplit('.', 1)
            filename = name[:250] + '.' + ext
        return filename