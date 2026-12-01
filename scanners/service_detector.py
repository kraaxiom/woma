# scanners/service_detector.py
"""
WOMA Service Detector - Banner grabbing and service detection
Version: Production 1.0
"""

import asyncio
import socket
import re
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass

from utils.logger import LoggerMixin
from core.exceptions import ScannerError

@dataclass
class Service:
    """Représentation d'un service détecté"""
    port: int
    protocol: str
    name: str
    version: Optional[str] = None
    banner: Optional[str] = None
    cpe: Optional[str] = None
    confidence: float = 0.5

class ServiceDetector(LoggerMixin):
    """
    Détecteur de services avec banner grabbing
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.timeout = config.get('request', {}).get('timeout', 5)
        
        # Signatures de services
        self.signatures = {
            'ssh': {
                'pattern': r'SSH-(\d+\.\d+)-([^\s]+)',
                'port': 22,
                'probes': [b'SSH-2.0-OpenSSH\r\n']
            },
            'http': {
                'pattern': r'Server:\s*(.+)',
                'port': 80,
                'probes': [b'HEAD / HTTP/1.0\r\n\r\n']
            },
            'https': {
                'pattern': r'Server:\s*(.+)',
                'port': 443,
                'probes': [b'HEAD / HTTP/1.0\r\n\r\n']
            },
            'ftp': {
                'pattern': r'220(.*)',
                'port': 21,
                'probes': [b'']
            },
            'smtp': {
                'pattern': r'220(.*)',
                'port': 25,
                'probes': [b'EHLO test.com\r\n']
            },
            'mysql': {
                'pattern': r'mysql',
                'port': 3306,
                'probes': [b'']
            },
            'redis': {
                'pattern': r'redis_version',
                'port': 6379,
                'probes': [b'INFO\r\n']
            }
        }
    
    async def detect_service(self, host: str, port: int, protocol: str = 'tcp') -> Optional[Service]:
        """
        Détecte le service sur un port
        """
        service_name = self._guess_service(port)
        
        # Tentative de banner grabbing
        banner = await self._grab_banner(host, port, protocol)
        
        if banner:
            # Identifier le service via la bannière
            for svc_name, sig in self.signatures.items():
                if svc_name == service_name:
                    match = re.search(sig['pattern'], banner, re.IGNORECASE)
                    if match:
                        version = match.group(1) if len(match.groups()) >= 1 else None
                        return Service(
                            port=port,
                            protocol=protocol,
                            name=svc_name,
                            version=version,
                            banner=banner[:200],
                            confidence=0.8
                        )
            
            # Service inconnu mais bannière obtenue
            return Service(
                port=port,
                protocol=protocol,
                name=service_name,
                banner=banner[:200],
                confidence=0.3
            )
        
        # Pas de bannière, retourne le service deviné
        return Service(
            port=port,
            protocol=protocol,
            name=service_name,
            confidence=0.2
        )
    
    def _guess_service(self, port: int) -> str:
        """Devine le service en fonction du port"""
        common_ports = {
            21: 'ftp',
            22: 'ssh',
            23: 'telnet',
            25: 'smtp',
            53: 'dns',
            80: 'http',
            110: 'pop3',
            111: 'rpcbind',
            135: 'msrpc',
            139: 'netbios',
            143: 'imap',
            443: 'https',
            445: 'microsoft-ds',
            993: 'imaps',
            995: 'pop3s',
            1723: 'pptp',
            3306: 'mysql',
            3389: 'rdp',
            5432: 'postgresql',
            5900: 'vnc',
            6379: 'redis',
            8080: 'http-alt',
            8443: 'https-alt',
            9200: 'elasticsearch',
            27017: 'mongodb'
        }
        return common_ports.get(port, 'unknown')
    
    async def _grab_banner(self, host: str, port: int, protocol: str) -> Optional[str]:
        """
        Tente de récupérer la bannière d'un service
        """
        try:
            if protocol == 'tcp':
                reader, writer = await asyncio.open_connection(host, port)
                
                # Envoyer une sonde spécifique si disponible
                for svc_name, sig in self.signatures.items():
                    if svc_name == self._guess_service(port):
                        for probe in sig['probes']:
                            writer.write(probe)
                            await writer.drain()
                            break
                
                # Lire la réponse
                try:
                    banner = await asyncio.wait_for(reader.read(1024), timeout=self.timeout)
                    writer.close()
                    await writer.wait_closed()
                    return banner.decode('utf-8', errors='ignore').strip()
                except:
                    writer.close()
                    await writer.wait_closed()
                    return None
                    
        except Exception as e:
            self.logger.debug(f"Banner grab failed for {host}:{port}: {e}")
        
        return None
    
    async def scan_ports(self, host: str, ports: List[int]) -> List[Service]:
        """
        Scanne une liste de ports et détecte les services
        """
        services = []
        tasks = []
        
        for port in ports:
            tasks.append(self._check_port(host, port))
        
        results = await asyncio.gather(*tasks)
        
        for port, is_open in results:
            if is_open:
                service = await self.detect_service(host, port)
                if service:
                    services.append(service)
        
        return services
    
    async def _check_port(self, host: str, port: int) -> Tuple[int, bool]:
        """
        Vérifie si un port est ouvert
        """
        try:
            _, writer = await asyncio.open_connection(host, port)
            writer.close()
            await writer.wait_closed()
            return (port, True)
        except:
            return (port, False)
    
    def get_manual_verification(self, service: Service) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        commands = {
            'ssh': f"ssh -p {service.port} test@{service.name}",
            'http': f"curl http://{service.name}:{service.port}",
            'https': f"curl -k https://{service.name}:{service.port}",
            'ftp': f"ftp {service.name} {service.port}",
            'smtp': f"nc -v {service.name} {service.port}",
            'mysql': f"mysql -h {service.name} -P {service.port} -u root",
            'redis': f"redis-cli -h {service.name} -p {service.port} INFO",
        }
        
        cmd = commands.get(service.name, f"nc -v {service.name} {service.port}")
        
        return {
            'title': f"Vérification manuelle - {service.name}",
            'command': cmd,
            'steps': [
                f"1. Exécuter: {cmd}",
                f"2. Vérifier la bannière: {service.banner}",
                f"3. Version détectée: {service.version}"
            ]
        }