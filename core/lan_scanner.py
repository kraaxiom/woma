# core/lan_scanner.py
"""
WOMA - Découverte du réseau local (LAN)
Version: Production 1.0

Objectif : lister les machines actives sur le même réseau local que WOMA
(IP, adresse MAC, fabricant si connu) SANS scapy/npcap ni privilèges admin.

Méthode :
1. Détermine l'IP locale + le sous-réseau /24 associé (heuristique standard
   pour un LAN domestique/bureau — voir _local_netmask pour la tentative de
   lecture du vrai masque via l'OS).
2. "Réveille" les machines du sous-réseau par une salve de connexions TCP
   (jamais d'ICMP brut : aucun privilège requis, fonctionne identiquement
   sur Windows/Linux/macOS). Un ConnectionRefusedError prouve qu'une machine
   est en ligne exactement comme un port ouvert — le port est fermé mais
   l'hôte a répondu.
3. Lit ensuite la table ARP du système d'exploitation (déjà peuplée par les
   échanges TCP ci-dessus) pour récupérer les adresses MAC — c'est le noyau
   qui a fait l'ARP, WOMA ne fabrique/n'injecte aucun paquet ARP.
4. Résout le fabricant depuis les 3 premiers octets de la MAC (OUI) via une
   table partielle intégrée. Fabricant "inconnu" si absent de la table —
   jamais de supposition.
"""

import asyncio
import ipaddress
import platform
import re
import socket
from typing import Dict, List, Optional

from utils.logger import LoggerMixin

_IS_WINDOWS = platform.system() == 'Windows'

# Ports sondés pour "réveiller" un hôte et peupler la table ARP. Choisis pour
# couvrir les services les plus répandus sur un LAN mixte (postes Windows,
# serveurs, routeurs, IoT) — un seul succès ou refus suffit à conclure "actif".
_PROBE_PORTS = (80, 443, 22, 445, 3389, 135, 8080, 53, 8443)

# Table OUI (3 premiers octets de la MAC) volontairement PARTIELLE — ne
# couvre que des fabricants très répandus sur un LAN grand public/bureau.
# Absence de correspondance = "Fabricant : inconnu", jamais une supposition.
_OUI_VENDORS: Dict[str, str] = {
    '00:1A:11': 'Google', '3C:5A:B4': 'Google', 'F4:F5:D8': 'Google',
    '00:17:88': 'Philips (Hue)', '00:0D:93': 'Apple', '3C:07:54': 'Apple',
    '00:1E:C2': 'Apple', '28:E0:2C': 'Apple', '3C:15:C2': 'Apple',
    '58:55:CA': 'Apple', '8C:85:90': 'Apple', 'A4:5E:60': 'Apple',
    '00:16:CB': 'Apple', 'AC:DE:48': 'Apple', 'D0:81:7A': 'Apple',
    'B8:27:EB': 'Raspberry Pi Foundation',
    'E4:5F:01': 'Raspberry Pi Foundation',
    '00:50:56': 'VMware', '00:0C:29': 'VMware', '00:1C:14': 'VMware',
    '08:00:27': 'Oracle VirtualBox', '52:54:00': 'QEMU/KVM',
    '00:15:5D': 'Microsoft Hyper-V',
    'DC:A6:32': 'TP-Link', '50:C7:BF': 'TP-Link', '98:DA:C4': 'TP-Link',
    '00:1D:0F': 'TP-Link', 'F4:F2:6D': 'TP-Link',
    '18:D6:C7': 'Xiaomi', '64:CC:2E': 'Xiaomi', '78:11:DC': 'Xiaomi',
    '34:CE:00': 'Samsung', '5C:0A:5B': 'Samsung', '8C:71:F8': 'Samsung',
    'E8:50:8B': 'Samsung', 'C0:BD:D1': 'Samsung',
    '00:1B:63': 'Huawei', '00:E0:FC': 'Huawei', '20:F3:A3': 'Huawei',
    '3C:97:0E': 'Huawei', '4C:54:99': 'Huawei',
    '00:26:5A': 'D-Link', '14:D6:4D': 'D-Link', '1C:7E:E5': 'D-Link',
    '00:0F:B5': 'Netgear', '20:E5:2A': 'Netgear', '84:1B:5E': 'Netgear',
    'A0:04:60': 'Netgear',
    '00:1F:33': 'Netgear', '00:14:6C': 'Netgear',
    '00:1D:7E': 'Cisco/Linksys', '00:23:69': 'Cisco', '00:1B:D4': 'Cisco',
    '00:0C:41': 'Linksys', '48:F8:B3': 'Linksys',
    '00:E0:4C': 'Realtek (carte réseau générique)',
    '00:1A:92': 'Intel', '00:1F:3C': 'Intel', '3C:A9:F4': 'Intel',
    '7C:7A:91': 'Intel', 'A4:C3:F0': 'Intel', 'F8:16:54': 'Intel',
    '00:24:D7': 'Intel', '68:F7:28': 'Intel',
    '00:03:93': 'Apple (ancien)', '00:0A:27': 'Apple (ancien)',
    'FC:FC:48': 'Amazon (Echo/Fire)', '68:37:E9': 'Amazon (Echo/Fire)',
    '74:C2:46': 'Amazon (Echo/Fire)', '84:D6:D0': 'Amazon (Echo/Fire)',
    '44:65:0D': 'Amazon (Echo/Fire)',
    '3C:71:BF': 'Nest/Google Home',
    '70:EE:50': 'Netatmo',
    '00:09:5B': 'Netgear (ancien)',
    'B0:BE:76': 'Espressif (ESP32/ESP8266 - IoT)',
    '24:0A:C4': 'Espressif (ESP32/ESP8266 - IoT)',
    '30:AE:A4': 'Espressif (ESP32/ESP8266 - IoT)',
    'AC:67:B2': 'Espressif (ESP32/ESP8266 - IoT)',
}


def _normalize_mac(mac: str) -> str:
    return mac.upper().replace('-', ':')


def _oui_lookup(mac: str) -> str:
    norm = _normalize_mac(mac)
    prefix = norm[:8]
    return _OUI_VENDORS.get(prefix, 'inconnu (OUI non répertorié)')


def get_local_ip() -> Optional[str]:
    """IP locale utilisée pour joindre l'extérieur (aucun paquet réellement
    envoyé — connect() en UDP ne fait que sélectionner la route/l'interface)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _local_netmask(local_ip: str) -> str:
    """Tente de lire le vrai masque de sous-réseau via l'OS. Retombe sur /24
    (le cas de très loin le plus courant en LAN domestique/bureau) si la
    lecture échoue — jamais une valeur inventée sans base, juste une
    hypothèse standard clairement documentée à l'utilisateur."""
    try:
        if _IS_WINDOWS:
            import subprocess
            out = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=5).stdout
            blocks = re.split(r'\r?\n\r?\n', out)
            for block in blocks:
                if local_ip in block:
                    m = re.search(r'Masque de sous-r[ée]seau[^\:]*:\s*([\d.]+)', block)
                    if not m:
                        m = re.search(r'Subnet Mask[^\:]*:\s*([\d.]+)', block)
                    if m:
                        return m.group(1)
        else:
            import subprocess
            out = subprocess.run(['ip', '-o', '-4', 'addr', 'show'], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                if local_ip in line:
                    m = re.search(r'/(\d+)', line)
                    if m:
                        return str(ipaddress.IPv4Network(f'0.0.0.0/{m.group(1)}').netmask)
    except Exception:
        pass
    return '255.255.255.0'


def local_subnet() -> Optional[ipaddress.IPv4Network]:
    local_ip = get_local_ip()
    if not local_ip:
        return None
    mask = _local_netmask(local_ip)
    try:
        return ipaddress.IPv4Network(f'{local_ip}/{mask}', strict=False)
    except ValueError:
        return ipaddress.IPv4Network(f'{local_ip}/24', strict=False)


async def _read_arp_table() -> Dict[str, str]:
    """Lit la table ARP du système (déjà peuplée par le noyau, WOMA n'envoie
    ni ne forge aucun paquet ARP). Retourne {ip: mac}."""
    table: Dict[str, str] = {}
    try:
        if _IS_WINDOWS:
            proc = await asyncio.create_subprocess_exec(
                'arp', '-a', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            text = out.decode('utf-8', errors='replace')
            for m in re.finditer(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})', text):
                table[m.group(1)] = _normalize_mac(m.group(2))
        else:
            proc = await asyncio.create_subprocess_exec(
                'ip', 'neigh', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            text = out.decode('utf-8', errors='replace')
            for m in re.finditer(r'(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})', text):
                table[m.group(1)] = _normalize_mac(m.group(2))
    except Exception:
        pass
    return table


class LANDiscovery(LoggerMixin):
    """`kra lan` — cartographie passive des machines actives sur le réseau
    local. Aucun paquet ARP forgé, aucun ICMP brut, aucune tentative
    d'authentification — uniquement des connexions TCP standard + lecture de
    la table ARP déjà tenue par l'OS."""

    def __init__(self, timeout: float = 0.6, concurrency: int = 120):
        self.timeout = timeout
        self.concurrency = concurrency

    async def _probe_host(self, ip: str, sem: asyncio.Semaphore) -> Optional[Dict]:
        open_ports: List[int] = []
        alive = False

        async def try_port(port: int):
            nonlocal alive
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout=self.timeout
                    )
                    alive = True
                    open_ports.append(port)
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                except ConnectionRefusedError:
                    # Port fermé mais hôte joignable : la machine est bien en ligne.
                    alive = True
                except (asyncio.TimeoutError, OSError):
                    pass

        await asyncio.gather(*(try_port(p) for p in _PROBE_PORTS))
        if not alive:
            return None
        return {'ip': ip, 'open_ports': sorted(open_ports)}

    async def discover(self, subnet: Optional[ipaddress.IPv4Network] = None,
                        progress_cb=None) -> Dict:
        if subnet is None:
            subnet = local_subnet()
        if subnet is None:
            raise RuntimeError("Impossible de déterminer le réseau local (aucune interface active détectée).")
        if subnet.num_addresses > 1024:
            # Sécurité anti-abus : jamais de sweep sur un bloc plus large qu'un /22.
            raise RuntimeError(
                f"Sous-réseau détecté trop large ({subnet}, {subnet.num_addresses} adresses) — "
                "kra lan se limite volontairement à /22 ou plus petit pour rester un scan LAN raisonnable."
            )

        local_ip = get_local_ip()
        hosts = [str(h) for h in subnet.hosts()]
        if progress_cb:
            progress_cb(f"[LAN] Sous-réseau détecté : {subnet} ({len(hosts)} adresses hôte)")

        sem = asyncio.Semaphore(self.concurrency)
        results = await asyncio.gather(*(self._probe_host(ip, sem) for ip in hosts))
        alive_hosts = [r for r in results if r]

        if progress_cb:
            progress_cb(f"[LAN] {len(alive_hosts)} machine(s) active(s) détectée(s), lecture de la table ARP…")

        arp_table = await _read_arp_table()

        # L'envoi d'un SYN TCP vers une IP du même sous-réseau oblige l'OS à
        # résoudre son adresse MAC AVANT même d'émettre le paquet — cette
        # résolution ARP réussit pour toute machine allumée et raccordée au
        # même segment L2, MEME si son pare-feu ignore ensuite silencieusement
        # le SYN (comportement par défaut très répandu sur smartphones/tablettes,
        # qui n'exposent aucun service TCP). Ne garder que les hôtes "alive"
        # côté TCP ferait donc disparaître exactement ces appareils-là ; on
        # fusionne alive_hosts ET la table ARP pour ne pas les perdre.
        hosts_set = set(hosts)
        by_ip = {h['ip']: h['open_ports'] for h in alive_hosts}
        candidate_ips = set(by_ip) | (set(arp_table) & hosts_set)

        devices = []
        for ip in candidate_ips:
            mac = arp_table.get(ip)
            devices.append({
                'ip': ip,
                'mac': mac,
                'vendor': _oui_lookup(mac) if mac else None,
                'open_ports': by_ip.get(ip, []),
                'detected_via': 'tcp' if ip in by_ip else 'arp',
                'is_self': ip == local_ip,
            })
        devices.sort(key=lambda d: tuple(int(x) for x in d['ip'].split('.')))

        arp_only = sum(1 for d in devices if d['detected_via'] == 'arp')
        if progress_cb and arp_only:
            progress_cb(f"[LAN] +{arp_only} machine(s) supplémentaire(s) via la table ARP (aucun port sondé n'a répondu)")

        return {
            'subnet': str(subnet),
            'local_ip': local_ip,
            'hosts_scanned': len(hosts),
            'devices_found': len(devices),
            'devices': devices,
            'note': (
                "Découverte passive : connexions TCP standard + lecture de la table ARP du "
                "système (fusionnées — un appareil dont le pare-feu ignore tous les ports "
                "sondés apparaît quand même s'il a répondu à la résolution ARP déclenchée par "
                "l'OS). Aucun paquet ARP forgé, aucun ICMP brut. Une machine peut malgré tout "
                "échapper à la détection si l'isolation client (AP/client isolation) est activée "
                "sur le point d'accès Wi-Fi — dans ce cas, ni le TCP ni l'ARP ne peuvent l'atteindre "
                "depuis cette machine, ce n'est pas un faux négatif de WOMA."
            ),
        }
