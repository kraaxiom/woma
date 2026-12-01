# utils/fingerprint_masquer.py
"""
WOMA Fingerprint Masquer - TCP/TLS/HTTP fingerprint spoofing
Version: Production 1.0
"""

import random
import struct
from typing import Dict, List, Optional

class FingerprintMasquer:
    """
    Masquage des fingerprints TCP/TLS/HTTP
    """
    
    @staticmethod
    def get_tcp_options() -> Dict:
        """
        Options TCP randomisées
        """
        return {
            'ttl': random.choice([64, 128, 255]),
            'window_size': random.choice([5840, 8192, 16384, 65535]),
            'mss': random.choice([1460, 1440, 1360]),
            'sack': random.choice([True, False]),
            'wscale': random.randint(0, 7),
            'timestamp': random.choice([True, False])
        }
    
    @staticmethod
    def get_tls_ja3() -> Dict:
        """
        Génère un fingerprint JA3 aléatoire (mais valide)
        """
        # Ciphers communs
        ciphers = [
            "0x1301", "0x1302", "0x1303",  # TLS 1.3
            "0xc02b", "0xc02f", "0xcca9",  # ECDHE
            "0x009c", "0x009d", "0x002f",  # RSA
            "0xc013", "0xc014",  # ECDHE (ancien)
            "0x0035", "0x003a",  # DHE
        ]
        
        # Extensions courantes
        extensions = [
            "0x0000", "0x000b", "0x000a", "0x0023", "0x0010",  # server_name, ec_point_formats, etc.
            "0x0017", "0x0033", "0xff01",  # extended_master_secret, key_share, renegotiation_info
        ]
        
        # Courbes elliptiques
        curves = ["0x001d", "0x0017", "0x0018"]  # x25519, secp256r1, secp384r1
        
        # Formats EC
        ec_formats = ["0x00", "0x01", "0x02"]  # uncompressed, ansiX962_compressed_prime, ansiX962_compressed_char2
        
        return {
            'ciphers': ','.join(random.sample(ciphers, random.randint(5, 10))),
            'extensions': ','.join(random.sample(extensions, random.randint(3, 6))),
            'curves': ','.join(random.sample(curves, random.randint(2, 3))),
            'ec_formats': ','.join(random.sample(ec_formats, random.randint(1, 3)))
        }
    
    @staticmethod
    def get_http2_settings() -> Dict:
        """
        Paramètres HTTP/2 randomisés
        """
        return {
            'header_table_size': random.choice([4096, 8192, 16384]),
            'enable_push': random.choice([0, 1]),
            'max_concurrent_streams': random.choice([100, 128, 256]),
            'initial_window_size': random.choice([65535, 131072, 262144]),
            'max_frame_size': random.choice([16384, 32768]),
            'max_header_list_size': random.choice([4096, 8192, 16384])
        }
    
    @staticmethod
    def get_http1_headers() -> Dict:
        """
        En-têtes HTTP/1.1 randomisés
        """
        accept_choices = [
            'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'application/json, text/plain, */*',
            'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8'
        ]
        
        accept_language_choices = [
            'en-US,en;q=0.9',
            'en-US,en;q=0.8,fr;q=0.6',
            'fr-FR,fr;q=0.9,en;q=0.8',
            'en-GB,en;q=0.9,fr;q=0.6'
        ]
        
        accept_encoding_choices = [
            'gzip, deflate, br',
            'gzip, deflate',
            'gzip, deflate, compress',
            'gzip, deflate, sdch'
        ]
        
        return {
            'Accept': random.choice(accept_choices),
            'Accept-Language': random.choice(accept_language_choices),
            'Accept-Encoding': random.choice(accept_encoding_choices),
            'Cache-Control': random.choice(['no-cache', 'max-age=0', '']),
            'Upgrade-Insecure-Requests': random.choice(['1', ''])
        }
    
    @staticmethod
    def get_platform_fingerprint() -> Dict:
        """
        Fingerprint de plateforme
        """
        platforms = [
            {
                'os': 'Windows',
                'version': random.choice(['10.0', '6.3', '6.2', '6.1']),
                'arch': 'x64',
                'user_agent_prefix': 'Windows NT 10.0; Win64; x64'
            },
            {
                'os': 'macOS',
                'version': random.choice(['10_15_7', '11_0_0', '12_0_0', '13_0_0']),
                'arch': 'x64',
                'user_agent_prefix': 'Macintosh; Intel Mac OS X 10_15_7'
            },
            {
                'os': 'Linux',
                'version': random.choice(['x86_64', 'i686']),
                'arch': 'x64',
                'user_agent_prefix': 'X11; Linux x86_64'
            },
            {
                'os': 'Android',
                'version': random.choice(['10', '11', '12', '13']),
                'arch': 'arm64',
                'user_agent_prefix': 'Linux; Android 10'
            },
            {
                'os': 'iOS',
                'version': random.choice(['14_0', '15_0', '16_0', '17_0']),
                'arch': 'arm64',
                'user_agent_prefix': 'iPhone; CPU iPhone OS 14_0 like Mac OS X'
            }
        ]
        
        return random.choice(platforms)
    
    @staticmethod
    def get_screen_fingerprint() -> Dict:
        """
        Fingerprint d'écran
        """
        resolutions = [
            (1920, 1080), (1366, 768), (1536, 864), (1440, 900),
            (1280, 720), (2560, 1440), (3840, 2160), (1680, 1050)
        ]
        width, height = random.choice(resolutions)
        
        return {
            'width': width,
            'height': height,
            'color_depth': random.choice([24, 30, 48]),
            'pixel_ratio': random.choice([1, 1.5, 2, 2.5, 3])
        }
    
    @staticmethod
    def get_timezone_fingerprint() -> Dict:
        """
        Fingerprint de timezone
        """
        timezones = [
            'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles',
            'Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Europe/Moscow',
            'Asia/Tokyo', 'Asia/Shanghai', 'Asia/Dubai', 'Asia/Singapore',
            'Australia/Sydney', 'Pacific/Auckland', 'Africa/Cairo', 'Africa/Johannesburg'
        ]
        
        return {
            'timezone': random.choice(timezones),
            'offset': random.randint(-12, 12) * 60
        }