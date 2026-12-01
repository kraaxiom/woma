# core/anonymizer.py
import random
import socket
import struct
from typing import Dict, Optional
from datetime import datetime
from fake_useragent import UserAgent
import ipaddress

class Anonymizer:
    """
    Gère l'anonymisation complète de la machine hôte.
    Toutes les informations envoyées au serveur distant sont contrôlées ici.
    """
    
    def __init__(self, identity_config: Dict):
        self.config = identity_config
        self.ua = UserAgent()
        
        # Informations réelles JAMAIS divulguées
        self._real_hostname = socket.gethostname()
        self._real_ip = self._get_real_ip()
        self._real_mac = self._get_real_mac()
        self._real_timezone = datetime.now().astimezone().tzname()
        
    def _get_real_ip(self) -> str:
        """Récupère l'IP réelle (usage interne uniquement)"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    def _get_real_mac(self) -> str:
        """Récupère la MAC réelle (usage interne uniquement)"""
        try:
            import uuid
            return ':'.join(['{:02x}'.format((uuid.getnode() >> i) & 0xff) 
                            for i in range(0,8*6,8)][::-1])
        except:
            return "00:00:00:00:00:00"
    
    # ===== MÉTHODES PUBLIQUES =====
    # Tout ce qui est envoyé au serveur passe par ici
    
    def get_spoofed_ip(self) -> str:
        """Retourne l'IP à envoyer (via headers X-Forwarded-For, etc.)"""
        network = self.config.get('network', {})
        if network.get('spoof_ip', False):
            ip = network.get('spoofed_ip', '10.10.10.10')
            if isinstance(ip, bool) or not ip:
                return '10.10.10.10'
            return str(ip)
        return network.get('source_ip', '127.0.0.1')
    
    def get_headers(self) -> Dict[str, str]:
        """
        Construit les headers HTTP avec TOUTES les informations spoofées
        C'est le point unique de génération des headers
        """
        headers = {}
        _default_browser = {
            'user_agent': 'random', 'languages': 'en-US,en;q=0.9',
            'timezone': 'UTC', 'viewport': '1920x1080', 'platform': 'Win32'
        }
        _default_gps = {'spoofed': False}

        # 1. User-Agent (jamais le vrai OS de la machine)
        ua_config = self.config.get('browser', _default_browser)
        if ua_config.get('user_agent', 'random') == "random":
            try:
                headers['User-Agent'] = self.ua.random
            except Exception:
                headers['User-Agent'] = random.choice(self._UA_FALLBACK_POOL)
        else:
            headers['User-Agent'] = ua_config['user_agent']

        # 2. En-têtes NAVIGATEUR réalistes uniquement.
        #    On n'ajoute AUCUN en-tête non-standard (X-Geo-*, X-Timezone, X-Platform,
        #    X-Screen-Resolution) : aucun vrai navigateur ne les envoie, ils trahiraient
        #    l'outil au lieu de l'anonymiser.
        headers['Accept-Language'] = ua_config.get('languages', 'en-US,en;q=0.9')
        headers['Accept-Encoding'] = 'gzip, deflate'  # 'br' exclu: paquet brotli non installe
        headers['Accept'] = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'

        # 3. IP dans les en-têtes UNIQUEMENT si explicitement demandé.
        #    ⚠️ Ne cache PAS l'IP (la connexion TCP porte la vraie IP) : c'est au mieux
        #    une tentative de tromper un log applicatif, au pire un marqueur suspect.
        if self.config.get('network', {}).get('spoof_ip', False):
            spoofed = self.get_spoofed_ip()
            headers['X-Forwarded-For'] = spoofed
            headers['X-Real-IP'] = spoofed

        # 4. Custom headers depuis la config (laisser vide en prod pour ne rien trahir)
        custom_headers = self.config.get('server', {}).get('headers', '')
        if custom_headers:
            for header in custom_headers.split(','):
                if ':' in header:
                    k, v = header.split(':', 1)
                    headers[k.strip()] = v.strip()

        return headers

    # Pool de repli si fake_useragent est indisponible (variés : ne révèle pas un OS unique)
    _UA_FALLBACK_POOL = [
        'Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1',
        'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0',
    ]
    
    def get_proxy_config(self) -> Dict:
        """Retourne la configuration proxy (toujours utilisée si activée)"""
        if self.config['proxy']['enabled']:
            return {
                'http': self.config['proxy']['http'],
                'https': self.config['proxy']['https'],
                'socks': self.config['proxy']['socks']
            }
        return {}
    
    def get_dns_servers(self) -> list:
        """DNS servers à utiliser (spoofés)"""
        return self.config['network']['dns'].split(', ')
    
    def get_tls_fingerprint(self) -> Dict:
        """
        Spoof le fingerprint TLS (JA3, etc.)
        Évite la détection via analyse TLS
        """
        return {
            'ciphers': self.config['tls']['ciphers'],
            'curves': self.config['tls']['curves'],
            'versions': self.config['tls']['versions']
        }
    
    def get_tcp_fingerprint(self) -> Dict:
        """
        Spoof le fingerprint TCP (TTL, window size, etc.)
        Évite la détection via analyse réseau
        """
        return {
            'ttl': self.config['tcp']['ttl'],
            'window_size': self.config['tcp']['window_size'],
            'mtu': self.config['tcp']['mtu']
        }
    
    def get_real_info(self) -> Dict:
        """
        INFO: Usage interne uniquement - JAMAIS envoyé
        Pour debug/audit interne uniquement
        """
        return {
            'real_ip': self._real_ip,
            'real_hostname': self._real_hostname,
            'real_mac': self._real_mac,
            'real_timezone': self._real_timezone
        }