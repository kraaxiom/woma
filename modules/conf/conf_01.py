# modules/conf/conf_01.py
"""
WSTG-CONF-01: Test Network Infrastructure Configuration
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import asyncio
import re
import socket
from typing import List, Dict, Optional
import urllib.parse
import ipaddress

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_01(BaseModule):
    """
    Module de test de la configuration réseau
    Vérifie les contrôles d'accès réseau, firewall, segmentation
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Network Infrastructure Configuration"
        self.wstg_id = "WSTG-CONF-01"
        self.description = "Test network infrastructure configuration and access controls"

        # Ports sensibles à vérifier
        self.sensitive_ports = {
        21: 'FTP - Cleartext credentials',
        23: 'Telnet - Cleartext communication',
        25: 'SMTP - Open relay possible',
        53: 'DNS - Zone transfer possible',
        445: 'SMB - Windows file sharing',
        1433: 'MSSQL - Database exposure',
        1521: 'Oracle - Database exposure',
        3306: 'MySQL - Database exposure',
        3389: 'RDP - Remote desktop',
        5432: 'PostgreSQL - Database exposure',
        27017: 'MongoDB - Database exposure',
        6379: 'Redis - Unauthenticated access possible',
        9200: 'Elasticsearch - Data exposure',
        11211: 'Memcached - Amplification attack',
        8080: 'HTTP Proxy - Open proxy possible',
        8443: 'HTTPS Alt - Web interface'
        }

        # Plages IP privées
        self.private_ranges = [
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '127.0.0.0/8'
        ]

        # Tests de firewall
        self.firewall_tests = [
        {
        'name': 'ICMP Ping',
        'protocol': 'icmp',
        'expected': 'blocked'
        },
        {
        'name': 'SYN Scan',
        'protocol': 'tcp',
        'ports': [22, 80, 443, 3389, 8080],
        'expected': 'filtered'
        },
        {
        'name': 'UDP Scan',
        'protocol': 'udp',
        'ports': [53, 123, 161, 500],
        'expected': 'filtered'
        }
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la configuration réseau
        """
        self.logger.info(f" Scan Network Infrastructure sur {self.target}")

        try:
            await asyncio.gather(
                self._analyze_network_headers(),
                self._test_sensitive_ports(),
                self._check_internal_ip_leaks(),
                self._test_access_controls(),
                self._analyze_firewall_config(),
                return_exceptions=True
            )
            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test d'accès aux services sensibles
        """
        self.logger.info(f" Exploitation Network Infrastructure sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'open_port':
                # Tenter de se connecter au port
                accessible = await self._test_port_access(vuln)

                if accessible:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.5
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

                    return confirmed

    async def _analyze_network_headers(self):
        """
        Analyse les en-têtes liés à la configuration réseau
        """
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(self.target), timeout=5)

            security_headers = {
            'Strict-Transport-Security': 'HSTS enabled - good',
            'X-Frame-Options': 'Clickjacking protection',
            'X-Content-Type-Options': 'MIME sniffing protection',
            'X-XSS-Protection': 'XSS filter',
            'Content-Security-Policy': 'CSP policy',
            'Referrer-Policy': 'Referrer policy',
            'Permissions-Policy': 'Permissions policy'
            }

            missing = []
            present = []

            for header, description in security_headers.items():
                if header.lower() in headers:
                    present.append(header)
                else:
                    missing.append(header)

            if missing:
                vuln = Vulnerability(
                id=f"{self.wstg_id}-HEAD-{len(self.vulnerabilities)+1}",
                name="Missing Security Headers",
                description=f"Security headers missing: {', '.join(missing[:5])}",
                severity=Severity.LOW,
                cvss=3.0,
                url=self.target,
                category='missing_headers',
                evidence=f"Present: {', '.join(present[:3])}",
                solution="Implement recommended security headers",
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur analyse headers: {e}")

    async def _test_sensitive_ports(self):
        """
        Teste les ports sensibles sur la cible
        """
        hostname = self._extract_hostname(self.target)

        async def check_port(port, description):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(hostname, port), timeout=2)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                vuln = Vulnerability(
                id=f"{self.wstg_id}-PORT-{len(self.vulnerabilities)+1}",
                name="Sensitive Port Exposed",
                description=f"Port {port} exposed: {description}",
                severity=Severity.HIGH,
                cvss=7.0,
                url=self.target,
                category='open_port',
                port=port,
                service=description,
                evidence=f"Port {port} is open",
                solution=self._get_port_solution(port),
                references=[]
                )
                self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(
            *[check_port(p, d) for p, d in self.sensitive_ports.items()],
            return_exceptions=True
        )

    async def _grab_banner(self, hostname: str, port: int) -> Optional[str]:
        """
        Tente de récupérer la bannière d'un service
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((hostname, port))

            # Envoyer une requête générique selon le port
            if port == 21: # FTP
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
            elif port == 25: # SMTP
                sock.send(b"HELO test.com\r\n")
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
            elif port == 80 or port == 8080: # HTTP
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
            elif port == 443 or port == 8443: # HTTPS
                banner = "HTTPS service (use openssl s_client)"
            else:
                sock.send(b"\r\n")
                banner = sock.recv(1024).decode('utf-8', errors='ignore')

                sock.close()
                return banner.strip()[:100] if banner else None

        except Exception as e:
            return None

    async def _check_internal_ip_leaks(self):
        """
        Vérifie les fuites d'adresses IP internes.

        Deux défauts corrigés par rapport à la version initiale :
          1. Une même IP répétée plusieurs fois dans la page (ex. un exemple
             de config copié-collé 5 fois dans une doc) créait 5 findings
             identiques au lieu d'un seul — dédoublonnage par IP unique.
          2. 127.0.0.0/8 (localhost) était traité comme les autres plages
             privées, alors que "127.0.0.1" est l'IP d'exemple la plus citée
             sur tout le web (tutoriels, snippets, configs par défaut de
             thèmes/widgets tiers) — quasiment jamais une vraie fuite. Exclu
             de cette détection spécifique.
        """
        try:
            response, status, headers = await asyncio.wait_for(
                self.http.get(self.target), timeout=5)

            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            ips = set(re.findall(ip_pattern, response))
            localhost_net = ipaddress.ip_network('127.0.0.0/8')

            for ip in ips:
                try:
                    ip_obj = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if ip_obj in localhost_net:
                    continue
                for private_range in self.private_ranges:
                    if private_range == '127.0.0.0/8':
                        continue
                    if ip_obj in ipaddress.ip_network(private_range):
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-IP-{len(self.vulnerabilities)+1}",
                        name="Internal IP Address Leak",
                        description=f"Internal IP address {ip} disclosed in response",
                        severity=Severity.MEDIUM,
                        cvss=4.0,
                        url=self.target,
                        category='ip_leak',
                        evidence=f"IP {ip} found in response",
                        solution="Filter internal IP addresses from responses",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        except Exception as e:
            self.logger.debug(f"Erreur check IP leaks: {e}")

    async def _test_access_controls(self):
        """
        Teste les contrôles d'accès réseau
        """
        # Tester l'accès à des chemins sensibles
        sensitive_paths = [
        '/admin', '/manager', '/console', '/phpmyadmin',
        '/server-status', '/server-info', '/.git', '/.env',
        '/backup', '/backups', '/tmp', '/logs', '/private'
        ]

        async def check_path(path):
            test_url = urllib.parse.urljoin(self.target, path)
            try:
                response, status, headers = await asyncio.wait_for(
                    self.http.get(test_url), timeout=5)
                if await self.looks_found(test_url, status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-PATH-{len(self.vulnerabilities)+1}",
                    name="Sensitive Path Accessible",
                    description=f"Sensitive path {path} is accessible without restrictions",
                    severity=Severity.HIGH,
                    cvss=7.0,
                    url=test_url,
                    category='sensitive_path',
                    evidence=f"Path {path} returned status {status}",
                    solution="Implement proper access controls",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)
            except Exception:
                pass

        await asyncio.gather(*[check_path(p) for p in sensitive_paths], return_exceptions=True)

    async def _analyze_firewall_config(self):
        """
        Analyse la configuration du firewall
        """
        hostname = self._extract_hostname(self.target)

        # Tester différents types de paquets
        firewall_issues = []

        # Test ICMP
        try:
            # Ping (simulé)
            response = await self._ping_host(hostname)
            if response:
                firewall_issues.append("ICMP Ping allowed")
        except:
            pass

            # Test ports filtrés vs fermés
            test_ports = [22, 80, 443, 8080, 8443, 3306, 5432]
            open_ports = 0
            filtered_ports = 0

            for port in test_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    result = sock.connect_ex((hostname, port))
                    sock.close()

                    if result == 0:
                        open_ports += 1
                    elif result == 10060 or result == 110: # Timeout/Connection refused
                        filtered_ports += 1
                except:
                    filtered_ports += 1

                    if filtered_ports > open_ports * 2:
                        # Probablement un firewall
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-FW-{len(self.vulnerabilities)+1}",
                        name="Firewall Detected",
                        description=f"Firewall detected: {filtered_ports} filtered ports",
                        severity=Severity.INFO,
                        cvss=0.0,
                        url=self.target,
                        category='firewall',
                        evidence=f"Filtered ports: {filtered_ports}, Open ports: {open_ports}",
                        solution="Review firewall rules for necessary services only",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

    async def _ping_host(self, hostname: str) -> bool:
        """
        Simule un ping (ne fonctionne pas réellement dans le navigateur)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            sock.settimeout(2)
            # Code réel de ping nécessiterait des privilèges
            sock.close()
            return True
        except:
            return False

    async def _test_port_access(self, vuln: Vulnerability) -> bool:
        """
        Teste l'accès à un port spécifique
        """
        if hasattr(vuln, 'port'):
            hostname = self._extract_hostname(self.target)
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex((hostname, vuln.port))
                sock.close()
                return result == 0
            except:
                pass
            return False

    def _extract_hostname(self, url: str) -> str:
        """
        Extrait le hostname de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        hostname = parsed.netloc or parsed.path
        if ':' in hostname:
            hostname = hostname.split(':')[0]
        return hostname

    def _get_port_solution(self, port: int) -> str:
        """
        Retourne la solution pour un port spécifique
        """
        solutions = {
        21: "FTP: Utiliser SFTP ou FTPS, restreindre par IP",
        23: "Telnet: Remplacer par SSH",
        25: "SMTP: Configurer l'authentification, limiter le relais",
        53: "DNS: Limiter les transferts de zone",
        445: "SMB: Bloquer sur les interfaces publiques",
        1433: "MSSQL: Ne pas exposer sur Internet, utiliser VPN",
        1521: "Oracle: Ne pas exposer sur Internet",
        3306: "MySQL: Ne pas exposer sur Internet, utiliser SSH tunnel",
        3389: "RDP: Utiliser VPN, changer le port, 2FA",
        5432: "PostgreSQL: Ne pas exposer sur Internet",
        27017: "MongoDB: Activer l'authentification, lier à localhost",
        6379: "Redis: Activer l'authentification, mode protégé",
        9200: "Elasticsearch: Activer l'authentification, firewall",
        11211: "Memcached: Ne pas exposer sur Internet",
        8080: "Proxy: Restreindre l'accès, authentification",
        8443: "HTTPS: Vérifier la configuration SSL/TLS"
        }
        return solutions.get(port, "Restreindre l'accès réseau à ce port")

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Utilisez nmap pour scanner les ports:",
        f" nmap -sV {self._extract_hostname(self.target)}",
        "2. Testez la connexion au port:",
        f" nc -zv {self._extract_hostname(self.target)} {getattr(vuln, 'port', '22')}",
        "3. Vérifiez les en-têtes de sécurité:",
        f" curl -I {self.target}",
        "4. Testez l'accès aux chemins sensibles"
        ],
        'tools': f"""
        # Scan de ports
        nmap -sV -p- {self._extract_hostname(self.target)}

        # Test de port spécifique
        nc -zv {self._extract_hostname(self.target)} {getattr(vuln, 'port', '22')}

        # En-têtes de sécurité
        curl -I {self.target}

        # Test de chemins sensibles
        curl -I {self.target}/admin
        curl -I {self.target}/.env
        curl -I {self.target}/backup
        """
        }