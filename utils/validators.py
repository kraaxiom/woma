# utils/validators.py
"""
WOMA Validators - Input validation utilities
Version: Production 1.0
"""

import re
import ipaddress
from typing import Any, List, Optional
from urllib.parse import urlparse

# ===== FONCTIONS D'AIDE POUR LES IMPORTS DIRECTS =====
# Ces fonctions sont utilisées par core/orchestrator.py et autres modules

def is_valid_url(url: str) -> bool:
    """Alias de validate_url pour la compatibilite"""
    return Validators.validate_url(url)


def validate_target(target: str) -> bool:
    """
    Valide une cible (URL ou IP)
    """
    if not target:
        return False
    
    # Essayer comme URL
    if Validators.validate_url(target):
        return True
    
    # Essayer comme IP
    if Validators.validate_ip(target):
        return True
    
    # Essayer comme domaine
    if Validators.validate_domain(target):
        return True
    
    return False

def validate_command(command: str) -> bool:
    """
    Valide une commande kra
    """
    if not command:
        return False
    
    # Commandes globales
    valid_commands = ['run', 'scan', 'config', 'interactive', 'graph', 
                      'topology', 'heatmap', 'report', 'help', 'version', 
                      'clear', 'neofetch', 'ports']
    
    base_cmd = command.split()[0] if ' ' in command else command
    
    if base_cmd in valid_commands:
        return True
    
    # Familles OWASP
    family_pattern = r'^[a-z]+-\d{2}(?:-(?:ora|mysql|mssql|pgsql|nosql|lfi|rfi))?$'
    if re.match(family_pattern, base_cmd):
        return True
    
    return False

# ===== CLASSE PRINCIPALE =====

class Validators:
    """Validation des entrées"""
    
    @staticmethod
    def validate_url(url: str, schemes: List[str] = None) -> bool:
        """
        Valide une URL
        """
        if schemes is None:
            schemes = ['http', 'https']
        
        try:
            parsed = urlparse(url)
            return parsed.scheme in schemes and bool(parsed.netloc)
        except:
            return False
    
    @staticmethod
    def validate_ip(ip: str) -> bool:
        """
        Valide une adresse IP
        """
        try:
            ipaddress.ip_address(ip)
            return True
        except:
            return False
    
    @staticmethod
    def validate_domain(domain: str) -> bool:
        """
        Valide un nom de domaine
        """
        pattern = r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain))
    
    @staticmethod
    def validate_email(email: str) -> bool:
        """
        Valide une adresse email
        """
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))
    
    @staticmethod
    def validate_port(port: int) -> bool:
        """
        Valide un numéro de port
        """
        return 1 <= port <= 65535
    
    @staticmethod
    def validate_http_method(method: str) -> bool:
        """
        Valide une méthode HTTP
        """
        valid_methods = {'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT'}
        return method.upper() in valid_methods
    
    @staticmethod
    def validate_http_status(status: int) -> bool:
        """
        Valide un code HTTP
        """
        return 100 <= status <= 599
    
    @staticmethod
    def validate_severity(severity: str) -> bool:
        """
        Valide un niveau de sévérité
        """
        valid_severities = {'info', 'low', 'medium', 'high', 'critical'}
        return severity.lower() in valid_severities
    
    @staticmethod
    def validate_cvss_score(score: float) -> bool:
        """
        Valide un score CVSS
        """
        return 0.0 <= score <= 10.0
    
    @staticmethod
    def validate_cve_id(cve: str) -> bool:
        """
        Valide un identifiant CVE
        """
        pattern = r'^CVE-\d{4}-\d{4,}$'
        return bool(re.match(pattern, cve, re.IGNORECASE))
    
    @staticmethod
    def validate_uuid(uuid: str) -> bool:
        """
        Valide un UUID
        """
        pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        return bool(re.match(pattern, uuid, re.IGNORECASE))
    
    @staticmethod
    def validate_jwt(token: str) -> bool:
        """
        Valide un token JWT (format)
        """
        parts = token.split('.')
        return len(parts) == 3
    
    @staticmethod
    def validate_base64(text: str) -> bool:
        """
        Valide une chaîne base64
        """
        pattern = r'^[A-Za-z0-9+/]+=*$'
        return bool(re.match(pattern, text))
    
    @staticmethod
    def validate_hex(text: str) -> bool:
        """
        Valide une chaîne hexadécimale
        """
        pattern = r'^[0-9a-f]+$'
        return bool(re.match(pattern, text, re.IGNORECASE))
    
    @staticmethod
    def validate_mac(mac: str) -> bool:
        """
        Valide une adresse MAC
        """
        pattern = r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$'
        return bool(re.match(pattern, mac))
    
    @staticmethod
    def validate_phone(phone: str) -> bool:
        """
        Valide un numéro de téléphone (simplifié)
        """
        pattern = r'^[\+]?[(]?[0-9]{1,4}[)]?[-\s\.]?[(]?[0-9]{1,4}[)]?[-\s\.]?[0-9]{1,4}[-\s\.]?[0-9]{1,4}$'
        return bool(re.match(pattern, phone))
    
    @staticmethod
    def validate_file_extension(ext: str) -> bool:
        """
        Valide une extension de fichier
        """
        pattern = r'^\.[a-zA-Z0-9]{1,10}$'
        return bool(re.match(pattern, ext))
    
    @staticmethod
    def sanitize_input(text: str, max_length: int = 1000) -> str:
        """
        Nettoie une entrée utilisateur
        """
        if not text:
            return ""
        
        # Limiter la longueur
        text = text[:max_length]
        
        # Supprimer les caractères de contrôle
        text = ''.join(char for char in text if ord(char) >= 32 or char in '\n\r\t')
        
        return text