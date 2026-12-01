# core/service_scanner.py
"""
WOMA Service Exposure Scanner — FTP/bases de données/SMB exposés
===================================================================
kra service-scan <hôte>   Recherche les services réseau exposés et
                          insuffisamment protégés (FTP, MySQL, PostgreSQL,
                          Redis, MongoDB, SMB, Telnet) — SANS identifiant.

Généralise à ces services la philosophie de `kra ssh-scan`/`kra panel-scan` :

  - Test d'un MÉCANISME D'ACCÈS DÉFINI PAR LE PROTOCOLE LUI-MÊME (FTP
    "anonymous", authentification PostgreSQL "trust", Redis sans mot de
    passe) : ce n'est PAS deviner un secret, c'est vérifier si une
    fonctionnalité standard du protocole est activée — WOMA le fait
    directement, exactement comme la méthode SSH "none" dans kra ssh-scan.
  - Test d'IDENTIFIANTS RÉELS (utilisateur/mot de passe) : JAMAIS testé par
    WOMA — cohérent avec `_exploit_mysql` dans core/exploiter.py, qui
    recommande déjà de tester les identifiants par défaut MANUELLEMENT.

Réutilise le moteur de sondes déjà existant (core/exploiter.PortExploiter)
plutôt que de le dupliquer — ce module ajoute seulement la couche
DÉCOUVERTE (quels ports sont ouverts) et la mise en forme standardisée des
findings (sévérité + manual_check), pour un usage en commande autonome sans
que l'opérateur ait à connaître le port à l'avance.

⚠️ Usage autorisé uniquement (serveur vous appartenant ou autorisé).
"""

import asyncio
from typing import Dict, List, Optional

from utils.logger import get_logger
from core.exploiter import PortExploiter

PROBE_TIMEOUT = 5

# port -> (service, sévérité de base si le port est simplement exposé)
_SERVICE_PORTS = {
    21:    ('ftp', 'info'),
    23:    ('telnet', 'high'),        # protocole en clair par nature
    139:   ('smb', 'medium'),
    445:   ('smb', 'medium'),
    3306:  ('mysql', 'info'),
    5432:  ('postgresql', 'info'),
    6379:  ('redis', 'medium'),       # ne devrait quasiment jamais être exposé publiquement
    27017: ('mongodb', 'medium'),     # idem
}

# Commande de vérification manuelle générique par service (utilisée quand
# l'évidence ne fournit pas déjà une commande plus spécifique)
_MANUAL_CHECK_TEMPLATES = {
    'ftp': "curl -v 'ftp://{host}:{port}/'",
    'telnet': "telnet {host} {port}",
    'smb': "smbclient -L //{host}/ -N   ou   enum4linux -a {host}",
    'mysql': "mysql -h {host} -P {port} -u root -p",
    'postgresql': "psql -h {host} -p {port} -U postgres",
    'redis': "redis-cli -h {host} -p {port} INFO",
    'mongodb': "mongosh --host {host} --port {port} --eval 'db.runCommand({{connectionStatus:1}})'",
}


def _finding(severity: str, name: str, evidence: str, solution: str = '', category: str = '',
             manual_check: Optional[str] = None) -> Dict:
    return {
        'severity': severity, 'name': name, 'evidence': evidence,
        'solution': solution, 'category': category, 'manual_check': manual_check,
    }


# Mots-clés dans l'evidence (déjà en français, produite par PortExploiter)
# qui indiquent une sévérité plus élevée que la simple exposition du port.
_HIGH_SIGNAL_PATTERNS = (
    'anonyme autorisée', 'sans authentification', 'sans mot de passe',
    "'trust' active", 'en clair', 'accessible sans',
)


class ServiceExposureScanner:
    """`kra service-scan` — découverte + audit credential-free de services réseau."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('ServiceExposureScanner')
        self.exploiter = PortExploiter()

    async def _tcp_open(self, host: str, port: int) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=PROBE_TIMEOUT)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            return False

    async def discover_ports(self, host: str, ports: Optional[List[int]] = None) -> List[int]:
        candidates = ports or list(_SERVICE_PORTS.keys())
        self.logger.info(f"🔍 Recherche de services exposés sur {host} ({len(candidates)} ports sondés)...")
        sem = asyncio.Semaphore(50)
        found: List[int] = []

        async def probe(port):
            async with sem:
                if await self._tcp_open(host, port):
                    found.append(port)

        await asyncio.gather(*[probe(p) for p in candidates])
        return sorted(found)

    def _findings_from_evidence(self, host: str, port: int, service: str, evidence: List[str]) -> List[Dict]:
        base_severity = _SERVICE_PORTS.get(port, (service, 'info'))[1]
        template = _MANUAL_CHECK_TEMPLATES.get(service, '')
        manual_check = template.format(host=host, port=port) if template else None

        findings = [_finding(
            base_severity, f"Service {service.upper()} exposé (port {port})",
            f"Port {port} ({service}) accessible depuis l'extérieur",
            solution="Restreindre l'accès par pare-feu/VPN à ce service sauf besoin métier documenté",
            category='service_exposed', manual_check=manual_check,
        )]

        for line in evidence:
            severity = 'high' if any(p in line.lower() for p in _HIGH_SIGNAL_PATTERNS) else 'medium'
            findings.append(_finding(
                severity, f"{service.upper()} — {line.split(':', 1)[0].strip() if ':' in line else service}",
                line, category=f'{service}_evidence', manual_check=manual_check,
            ))
        return findings

    async def scan_port(self, host: str, port: int) -> Dict:
        service, _ = _SERVICE_PORTS.get(port, ('generic', 'info'))
        self.logger.info(f"🧪 Audit {service} sur {host}:{port}...")
        result = await self.exploiter.exploit(host, port, {'service': service})
        findings = self._findings_from_evidence(host, port, service, result.evidence)
        return {
            'host': host, 'port': port, 'service': service,
            'reachable': result.success, 'data': result.data, 'findings': findings,
        }

    async def scan(self, host: str, ports: Optional[List[int]] = None) -> Dict:
        open_ports = await self.discover_ports(host, ports)
        if not open_ports:
            self.logger.info(f"   [X] Aucun service FTP/SMB/base de données détecté sur {host}")
            return {'host': host, 'ports_scanned': ports or list(_SERVICE_PORTS.keys()),
                    'ports_open': [], 'results': [], 'findings': []}

        self.logger.info(f"   [+] {len(open_ports)} service(s) exposé(s) : {', '.join(map(str, open_ports))}")
        results = []
        for port in open_ports:
            results.append(await self.scan_port(host, port))

        return {
            'host': host,
            'ports_scanned': ports or list(_SERVICE_PORTS.keys()),
            'ports_open': open_ports,
            'results': results,
            'findings': [f for r in results for f in r['findings']],
        }
