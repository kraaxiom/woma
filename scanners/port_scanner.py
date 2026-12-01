# scanners/port_scanner.py
"""
WOMA Port Scanner - Pure Python implementation (no nmap dependency)
Version: Production 1.0
"""

import asyncio
import socket
import re
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
from datetime import datetime

from utils.logger import LoggerMixin
from core.exceptions import ScannerError

class PortState(Enum):
    """État d'un port"""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"

class ServiceProtocol(Enum):
    """Protocole de service"""
    TCP = "tcp"
    UDP = "udp"

@dataclass
class Port:
    """Représentation d'un port"""
    port: int
    protocol: ServiceProtocol
    state: PortState
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    target: Optional[str] = None

@dataclass
class ScanResult:
    """Résultat d'un scan de ports"""
    target: str
    start_time: float
    end_time: float
    ports: List[Port]
    command: str

class PortScanner(LoggerMixin):
    """
    Scanner de ports en Python pur - Sans dépendance nmap
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.timeout = config.get('request', {}).get('timeout', 3)
        self.concurrent = config.get('request', {}).get('threads', 50)
        
        # Dictionnaire des services connus par port
        self.common_services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
            135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
            445: "microsoft-ds", 993: "imaps", 995: "pop3s",
            1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
            5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
            9200: "elasticsearch", 27017: "mongodb"
        }
        
        self.logger.info("✅ PortScanner initialisé (mode Python pur)")
    
    async def scan(self, target: str, ports: str = "1-1000", 
                   scan_type: str = "syn", **kwargs) -> ScanResult:
        """
        Scan de ports avec sockets Python
        """
        self.logger.info(f"🔍 Scanning ports on {target} ({ports})")
        
        start_time = asyncio.get_event_loop().time()
        
        # Parser la plage de ports
        port_list = self._parse_ports(ports)
        self.logger.info(f"  {len(port_list)} ports à scanner")
        
        # Scanner les ports avec semaphore pour limiter la concurrence
        semaphore = asyncio.Semaphore(self.concurrent)
        
        async def scan_port(port: int) -> Optional[Port]:
            async with semaphore:
                return await self._scan_single_port(target, port)
        
        # Lancer tous les scans en parallèle
        tasks = [scan_port(port) for port in port_list]
        results = await asyncio.gather(*tasks)
        
        # Filtrer les ports ouverts
        ports_found = [p for p in results if p is not None]
        
        end_time = asyncio.get_event_loop().time()
        
        self.logger.info(f"  Trouvé {len(ports_found)} ports ouverts")
        for p in ports_found:
            self.logger.info(f"    Port {p.port}: {p.service or 'unknown'}")
        
        return ScanResult(
            target=target,
            start_time=start_time,
            end_time=end_time,
            ports=ports_found,
            command=f"python-port-scan {target} {ports}"
        )
    
    async def _scan_single_port(self, target: str, port: int) -> Optional[Port]:
        """
        Scanne un seul port avec connexion TCP
        """
        try:
            # Créer une connexion
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port),
                timeout=self.timeout
            )
            
            # Port ouvert !
            service = self.common_services.get(port, "unknown")
            
            # Essayer de récupérer une bannière (pour certains services)
            banner = None
            if port in [21, 22, 25, 80, 443, 8080, 8443]:
                banner = await self._grab_banner(reader, writer, port)
            
            writer.close()
            await writer.wait_closed()
            
            return Port(
                port=port,
                protocol=ServiceProtocol.TCP,
                state=PortState.OPEN,
                service=service,
                banner=banner,
                target=target
            )
            
        except asyncio.TimeoutError:
            # Timeout = port filtré (pas de réponse)
            return None
        except ConnectionRefusedError:
            # Connexion refusée = port fermé
            return None
        except Exception as e:
            self.logger.debug(f"Erreur scan port {port}: {e}")
            return None
    
    async def _grab_banner(self, reader: asyncio.StreamReader, 
                          writer: asyncio.StreamWriter, 
                          port: int) -> Optional[str]:
        """
        Tente de récupérer une bannière
        """
        try:
            # Envoyer une sonde selon le port
            probes = {
                21: b"\r\n",                    # FTP
                22: b"\r\n",                    # SSH
                25: b"EHLO test\r\n",           # SMTP
                80: b"HEAD / HTTP/1.0\r\n\r\n", # HTTP
                443: b"HEAD / HTTP/1.0\r\n\r\n",# HTTPS
                8080: b"HEAD / HTTP/1.0\r\n\r\n",
                8443: b"HEAD / HTTP/1.0\r\n\r\n"
            }
            
            probe = probes.get(port)
            if probe:
                writer.write(probe)
                await writer.drain()
            
            # Lire la réponse
            banner = await asyncio.wait_for(
                reader.read(1024),
                timeout=2
            )
            
            return banner.decode('utf-8', errors='ignore').strip()[:200]
            
        except Exception as e:
            self.logger.debug(f"Erreur grab banner port {port}: {e}")
            return None
    
    def _parse_ports(self, ports_str: str) -> List[int]:
        """
        Parse une chaîne de ports comme "1-1000" ou "22,80,443"
        """
        ports = []
        
        if ',' in ports_str:
            # Liste de ports: 22,80,443
            for part in ports_str.split(','):
                if '-' in part:
                    # Plage dans la liste
                    start, end = map(int, part.split('-'))
                    ports.extend(range(start, end + 1))
                else:
                    ports.append(int(part))
        elif '-' in ports_str:
            # Plage: 1-1000
            start, end = map(int, ports_str.split('-'))
            ports = list(range(start, end + 1))
        else:
            # Port unique
            ports = [int(ports_str)]
        
        return ports
    
    async def quick_scan(self, target: str) -> List[Port]:
        """Scan rapide des ports courants"""
        result = await self.scan(target, "21,22,23,25,53,80,443,8080,8443,3306,5432,6379,27017")
        return result.ports
    
    async def full_scan(self, target: str) -> ScanResult:
        """Scan complet (1-10000 - limité pour performance)"""
        return await self.scan(target, "1-10000")
    
    def generate_zenmap_report(self, results: ScanResult) -> str:
        """
        Génère un rapport au format Zenmap (ASCII art)
        """
        ports = results.ports
        target = results.target
        duration = results.end_time - results.start_time
        
        report = []
        report.append("="*80)
        report.append(" " * 30 + "WOMA PORT SCANNER (Python Pur)")
        report.append("="*80)
        report.append(f"Target: {target}")
        report.append(f"Scan started: {datetime.fromtimestamp(results.start_time).strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Scan duration: {duration:.2f} seconds")
        report.append("="*80)
        report.append("")
        
        # Tableau des ports
        report.append("PORT     STATE    SERVICE")
        report.append("-"*40)
        
        for port in ports:
            if port.state == PortState.OPEN:
                state_display = "OPEN"
                report.append(
                    f"{port.port:5}/{port.protocol.value:<4} {state_display:<7} {port.service}"
                )
        
        if not ports:
            report.append("No open ports found")
        
        report.append("")
        report.append("="*80)
        report.append("SUMMARY")
        report.append("-"*40)
        report.append(f"Total ports scanned: {len(self._parse_ports('1-1000'))}")
        report.append(f"Open ports: {len(ports)}")
        report.append("")
        report.append("="*80)
        
        return "\n".join(report)
    
    def to_dict(self, scan_result: ScanResult) -> Dict:
        """
        Convertit un résultat de scan en dictionnaire pour JSON
        """
        return {
            'target': scan_result.target,
            'start_time': scan_result.start_time,
            'end_time': scan_result.end_time,
            'duration': scan_result.end_time - scan_result.start_time,
            'ports': [
                {
                    'port': p.port,
                    'protocol': p.protocol.value,
                    'state': p.state.value,
                    'service': p.service,
                    'version': p.version,
                    'banner': p.banner
                }
                for p in scan_result.ports
            ],
            'summary': {
                'total_ports_scanned': len(self._parse_ports('1-1000')),
                'open_ports': len(scan_result.ports)
            }
        }