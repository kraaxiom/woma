# utils/network_utils.py
"""
WOMA Network Utilities - Socket and network tools
Version: Production 1.0
"""

import asyncio
import socket
import struct
import ipaddress
from typing import List, Tuple, Optional
import netifaces

from utils.logger import get_logger

logger = get_logger()

class NetworkUtils:
    """
    Utilitaires réseau (sockets, interfaces, etc.)
    """
    
    @staticmethod
    def get_local_ip() -> str:
        """Récupère l'IP locale"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    @staticmethod
    def get_public_ip() -> Optional[str]:
        """Récupère l'IP publique (via requête HTTP)"""
        import requests
        try:
            response = requests.get('https://api.ipify.org', timeout=5)
            return response.text.strip()
        except:
            return None
    
    @staticmethod
    def get_interfaces() -> List[Dict]:
        """Liste les interfaces réseau"""
        interfaces = []
        
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            
            info = {
                'name': iface,
                'mac': None,
                'ipv4': [],
                'ipv6': []
            }
            
            # Adresse MAC
            if netifaces.AF_LINK in addrs:
                info['mac'] = addrs[netifaces.AF_LINK][0]['addr']
            
            # IPv4
            if netifaces.AF_INET in addrs:
                for addr in addrs[netifaces.AF_INET]:
                    info['ipv4'].append({
                        'address': addr['addr'],
                        'netmask': addr.get('netmask'),
                        'broadcast': addr.get('broadcast')
                    })
            
            # IPv6
            if netifaces.AF_INET6 in addrs:
                for addr in addrs[netifaces.AF_INET6]:
                    info['ipv6'].append({
                        'address': addr['addr'],
                        'netmask': addr.get('netmask')
                    })
            
            interfaces.append(info)
        
        return interfaces
    
    @staticmethod
    async def tcp_connect(host: str, port: int, timeout: int = 5) -> bool:
        """
        Teste une connexion TCP
        """
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except:
            return False
    
    @staticmethod
    async def udp_connect(host: str, port: int, timeout: int = 5) -> bool:
        """
        Teste une connexion UDP
        """
        try:
            transport, _ = await asyncio.wait_for(
                asyncio.get_event_loop().create_datagram_endpoint(
                    lambda: asyncio.DatagramProtocol(),
                    remote_addr=(host, port)
                ),
                timeout=timeout
            )
            transport.close()
            return True
        except:
            return False
    
    @staticmethod
    async def icmp_ping(host: str, timeout: int = 5) -> bool:
        """
        Ping ICMP (nécessite des privilèges)
        """
        try:
            # Utiliser ping système
            proc = await asyncio.create_subprocess_exec(
                'ping', '-c', '1', '-W', str(timeout), host,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await proc.communicate()
            return proc.returncode == 0
        except:
            return False
    
    @staticmethod
    def ip_to_int(ip: str) -> int:
        """Convertit une IP en entier"""
        return struct.unpack('!I', socket.inet_aton(ip))[0]
    
    @staticmethod
    def int_to_ip(ip_int: int) -> str:
        """Convertit un entier en IP"""
        return socket.inet_ntoa(struct.pack('!I', ip_int))
    
    @staticmethod
    def cidr_to_range(cidr: str) -> Tuple[str, str]:
        """
        Convertit un CIDR en plage d'IP
        """
        network = ipaddress.ip_network(cidr)
        return (str(network[0]), str(network[-1]))
    
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """Vérifie si une IP est privée"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private
        except:
            return False
    
    @staticmethod
    def is_loopback_ip(ip: str) -> bool:
        """Vérifie si une IP est loopback"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_loopback
        except:
            return False
    
    @staticmethod
    async def port_scan(host: str, ports: List[int], timeout: int = 2) -> List[int]:
        """
        Scan de ports simple
        """
        open_ports = []
        
        async def check_port(port):
            if await NetworkUtils.tcp_connect(host, port, timeout):
                open_ports.append(port)
        
        tasks = [check_port(port) for port in ports]
        await asyncio.gather(*tasks)
        
        return sorted(open_ports)
    
    @staticmethod
    def ip_range(start: str, end: str) -> List[str]:
        """
        Génère une liste d'IP entre deux adresses
        """
        start_int = NetworkUtils.ip_to_int(start)
        end_int = NetworkUtils.ip_to_int(end)
        
        return [NetworkUtils.int_to_ip(i) for i in range(start_int, end_int + 1)]
    
    @staticmethod
    def get_default_gateway() -> Optional[str]:
        """Récupère la passerelle par défaut"""
        try:
            import netifaces
            gateways = netifaces.gateways()
            default = gateways.get('default', {}).get(netifaces.AF_INET)
            if default:
                return default[0]
        except:
            pass
        return None