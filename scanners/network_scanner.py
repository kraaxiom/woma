# scanners/network_scanner.py
"""
WOMA Network Scanner - ARP, ICMP, network discovery
Version: Production 1.0
"""

import asyncio
import socket
import struct
import ipaddress
import subprocess
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass

from utils.logger import LoggerMixin
from core.exceptions import ScannerError

@dataclass
class Host:
    """Représentation d'un hôte réseau"""
    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    status: str = 'unknown'  # up, down, filtered
    latency: float = 0.0
    open_ports: List[int] = None

class NetworkScanner(LoggerMixin):
    """
    Scanner réseau avec ARP, ICMP, etc.
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.interface = config.get('network', {}).get('interface', 'eth0')
        self.timeout = config.get('request', {}).get('timeout', 2)
        
    async def ping_scan(self, network: str) -> List[Host]:
        """
        Scan un réseau avec ping (ICMP)
        """
        self.logger.info(f"🔍 Ping scanning {network}")
        
        hosts = []
        network_obj = ipaddress.ip_network(network)
        
        tasks = []
        for ip in network_obj.hosts():
            tasks.append(self._ping_host(str(ip)))
        
        results = await asyncio.gather(*tasks)
        hosts = [r for r in results if r]
        
        self.logger.info(f"✅ Found {len(hosts)} live hosts")
        return hosts
    
    async def _ping_host(self, ip: str) -> Optional[Host]:
        """
        Ping un hôte spécifique
        """
        try:
            # Commande ping adaptée à l'OS
            import platform
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            count = '1'
            
            cmd = ['ping', param, count, '-W', str(self.timeout), ip]
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, _ = await process.communicate()
            
            if process.returncode == 0:
                # Extraire le temps de latence
                latency = 0.0
                import re
                match = re.search(r'time[=<]\s*(\d+\.?\d*)\s*ms', stdout.decode())
                if match:
                    latency = float(match.group(1))
                
                return Host(
                    ip=ip,
                    status='up',
                    latency=latency
                )
        except Exception as e:
            self.logger.debug(f"Error pinging {ip}: {e}")
        
        return None
    
    async def arp_scan(self, network: str) -> List[Host]:
        """
        Scan ARP pour découvrir les hôtes
        """
        self.logger.info(f"🔍 ARP scanning {network}")
        
        try:
            # Utiliser arp-scan si disponible
            cmd = ['arp-scan', '--localnet']
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, _ = await process.communicate()
            
            hosts = []
            for line in stdout.decode().split('\n'):
                parts = line.split()
                if len(parts) >= 2 and '.' in parts[0]:
                    ip = parts[0]
                    mac = parts[1] if len(parts) > 1 else None
                    hosts.append(Host(ip=ip, mac=mac, status='up'))
            
            return hosts
            
        except Exception as e:
            self.logger.debug(f"ARP scan failed: {e}")
            
            # Fallback: utiliser ping scan
            return await self.ping_scan(network)
    
    async def traceroute(self, host: str) -> List[Dict]:
        """
        Effectue un traceroute vers un hôte
        """
        self.logger.info(f"🔍 Traceroute to {host}")
        
        hops = []
        
        try:
            import platform
            cmd = ['tracert' if platform.system().lower() == 'windows' else 'traceroute', host]
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, _ = await process.communicate()
            
            for line in stdout.decode().split('\n'):
                # Parser la sortie (simplifié)
                import re
                match = re.search(r'(\d+)\s+(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    hops.append({
                        'hop': int(match.group(1)),
                        'ip': match.group(2)
                    })
                    
        except Exception as e:
            self.logger.debug(f"Traceroute failed: {e}")
        
        return hops
    
    async def os_detection(self, ip: str) -> Optional[str]:
        """
        Détection du système d'exploitation (basique)
        """
        try:
            # TTL initial
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            sock.settimeout(self.timeout)
            
            # Analyse TTL
            ttl_patterns = {
                64: 'Linux/Unix',
                128: 'Windows',
                255: 'Cisco/Network'
            }
            
            # Cette analyse nécessite plus de sophistication
            return None
            
        except Exception as e:
            return None
    
    def get_manual_verification(self, host: Host) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {host.ip}",
            'steps': [
                f"1. Ping: ping {host.ip}",
                f"2. ARP: arp -a | grep {host.ip}",
                f"3. Traceroute: traceroute {host.ip}",
                f"4. Nmap: nmap -sn {host.ip}"
            ]
        }