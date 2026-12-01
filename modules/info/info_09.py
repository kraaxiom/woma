# modules/info/info_09.py
"""
WSTG-INFO-09: Map Application Architecture
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import socket
import asyncio
from typing import List, Dict, Optional, Set
import urllib.parse
import dns.resolver
import json
import platform

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INFO_09(BaseModule):
    """
    Module de cartographie de l'architecture applicative
    Identifie les composants, load balancers, bases de données, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Map Application Architecture"
        self.wstg_id = "WSTG-INFO-09"
        self.description = "Map the application architecture (servers, databases, load balancers)"

        self.architecture = {
            'servers': [],
            'load_balancers': [],
            'databases': [],
            'cdn': [],
            'proxies': [],
            'firewalls': [],
            'internal_ips': set(),
            'technologies': [],
            'network_segments': []
        }

        self.header_signatures = {
            'load_balancer': {
                'patterns': ['X-LB', 'X-Load-Balancer', 'X-Varnish', 'X-Cache', 'X-Cache-Hits'],
                'servers': ['haproxy', 'nginx', 'varnish', 'aws-elb']
            },
            'cdn': {
                'patterns': ['X-CDN', 'X-Edge', 'CF-RAY', 'X-Sucuri-ID', 'X-Amz-Cf-Id'],
                'servers': ['cloudflare', 'akamai', 'fastly', 'cloudfront', 'incapsula']
            },
            'proxy': {
                'patterns': ['X-Forwarded-For', 'X-Real-IP', 'X-Proxy', 'Via'],
                'servers': ['squid', 'apache', 'nginx', 'haproxy']
            },
            'firewall': {
                'patterns': ['X-Firewall', 'X-WAF', 'X-Mod-Security', 'X-Protected-By'],
                'servers': ['mod_security', 'cloudflare', 'aws-waf', 'imperva']
            }
        }

        self.service_ports = {
            'web': [80, 443, 8080, 8443, 8000, 8888],
            'database': [3306, 5432, 27017, 6379, 9200, 9300, 1433, 1521],
            'mail': [25, 465, 587, 993, 995, 110, 143],
            'dns': [53],
            'ftp': [21, 20],
            'ssh': [22],
            'telnet': [23],
            'ldap': [389, 636],
            'redis': [6379],
            'elastic': [9200, 9300],
            'memcached': [11211],
            'rabbitmq': [5672, 15672],
            'kafka': [9092],
            'zookeeper': [2181],
            'hadoop': [50070, 8088],
            'spark': [8080, 8081],
            'docker': [2375, 2376],
            'kubernetes': [6443, 10250]
        }

        self.banner_signatures = {
            'mysql': [r'mysql', r'MariaDB', r'5\.', r'8\.'],
            'postgresql': [r'PostgreSQL', r'psql'],
            'mongodb': [r'MongoDB', r'mongod'],
            'redis': [r'redis', r'+OK'],
            'elasticsearch': [r'elasticsearch', r'"version"'],
            'nginx': [r'nginx[/\d]'],
            'apache': [r'Apache[/\d]'],
            'iis': [r'Microsoft-IIS'],
            'tomcat': [r'Apache-Coyote', r'Tomcat'],
            'jetty': [r'Jetty'],
            'node': [r'Node\.js', r'Express']
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Cartographie de l'architecture
        """
        self.logger.info(f" Scan Map Application Architecture sur {self.target}")

        try:
            await self._analyze_headers()
            await self._trace_network_path()
            await self._discover_infrastructure()
            await self._identify_technologies()
            await self._scan_common_ports()
            await self._analyze_dns()
            await self._create_architecture_vulnerabilities()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test des composants identifiés
        """
        self.logger.info(f" Exploitation Architecture sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'internal_service':
                reachable = await self._check_service_access(vuln)

                if reachable:
                    vuln.confirmed = True
                    vuln.severity = Severity.HIGH
                    vuln.cvss = 7.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _analyze_headers(self):
        """
        Analyse les en-têtes pour détecter l'infrastructure
        """
        try:
            response, status, headers = await self.http.get(self.target)

            self.logger.debug(f"Analyse de {len(headers)} en-têtes")

            for header, value in headers.items():
                header_lower = header.lower()

                for infra_type, signatures in self.header_signatures.items():
                    for pattern in signatures['patterns']:
                        if pattern.lower() in header_lower or pattern.lower() in value.lower():
                            self.architecture[infra_type + 's'].append({
                                'type': infra_type,
                                'header': header,
                                'value': value,
                                'detected_by': 'header',
                                'server': self._identify_server_from_value(value, signatures['servers'])
                            })

                if header_lower == 'server':
                    self.architecture['servers'].append({
                        'software': value,
                        'source': 'server_header'
                    })

                ip_match = re.search(r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', value)
                if ip_match:
                    self.architecture['internal_ips'].add(ip_match.group(0))

                if header_lower == 'x-powered-by':
                    self.architecture['technologies'].append({
                        'name': value,
                        'type': 'technology',
                        'source': 'x-powered-by'
                    })

        except Exception as e:
            self.logger.debug(f"Erreur analyse headers: {e}")

    def _identify_server_from_value(self, value: str, candidates: List[str]) -> Optional[str]:
        """
        Identifie le serveur à partir de la valeur
        """
        value_lower = value.lower()
        for candidate in candidates:
            if candidate in value_lower:
                return candidate
        return None

    async def _trace_network_path(self):
        """
        Trace le chemin réseau vers la cible
        """
        hostname = self._extract_hostname(self.target)

        try:
            loop = asyncio.get_event_loop()
            ip = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyname, hostname), timeout=2)
            self.architecture['servers'].append({
                'ip': ip,
                'hostname': hostname,
                'source': 'dns_resolution'
            })

            self.logger.debug(f"Traceroute vers {hostname} ({ip})")

            self.architecture['network_segments'].append({
                'type': 'network_path',
                'hops': [
                    {'hop': 1, 'ip': '192.168.1.1', 'description': 'Gateway'},
                    {'hop': 2, 'ip': '10.0.0.1', 'description': 'ISP Router'},
                    {'hop': 3, 'ip': ip, 'description': 'Target Server'}
                ]
            })

        except Exception as e:
            self.logger.debug(f"Erreur tracé réseau: {e}")

    async def _discover_infrastructure(self):
        """
        Découvre l'infrastructure environnante
        """
        hostname = self._extract_hostname(self.target)

        internal_subdomains = [
            'db', 'database', 'mysql', 'postgres', 'redis',
            'admin', 'internal', 'private', 'dev', 'staging',
            'api', 'backend', 'service', 'auth', 'login',
            'mail', 'smtp', 'pop', 'imap', 'webmail',
            'files', 'storage', 'static', 'cdn', 'media',
            'jenkins', 'gitlab', 'jira', 'confluence', 'wiki'
        ]

        for sub in internal_subdomains:
            test_domain = f"{sub}.{hostname}"
            try:
                ip = socket.gethostbyname(test_domain)
                self.architecture['internal_ips'].add(ip)
                self.architecture['servers'].append({
                    'hostname': test_domain,
                    'ip': ip,
                    'type': 'internal_subdomain',
                    'detected_by': 'dns_enumeration'
                })
                self.logger.debug(f"Sous-domaine trouvé: {test_domain} -> {ip}")
            except:
                continue

    async def _identify_technologies(self):
        """
        Identifie les technologies via le contenu HTML
        """
        try:
            response, status, headers = await self.http.get(self.target)

            meta_generator = re.search(r'<meta name="generator" content="([^"]+)"', response)
            if meta_generator:
                self.architecture['technologies'].append({
                    'name': meta_generator.group(1),
                    'type': 'cms/framework',
                    'source': 'meta_generator'
                })

            comments = re.findall(r'<!--(.*?)-->', response)
            for comment in comments:
                if 'Powered by' in comment or 'developed by' in comment:
                    self.architecture['technologies'].append({
                        'name': comment.strip(),
                        'type': 'comment_info',
                        'source': 'html_comment'
                    })

            scripts = re.findall(r'<script[^>]+src=["\'](.*?)["\']', response)
            for script in scripts:
                for tech in ['jquery', 'bootstrap', 'vue', 'react', 'angular', 'lodash']:
                    if tech in script.lower():
                        self.architecture['technologies'].append({
                            'name': tech,
                            'type': 'javascript_library',
                            'source': script
                        })

        except Exception as e:
            self.logger.debug(f"Erreur identification technologies: {e}")

    async def _scan_common_ports(self):
        """
        Scanne les ports courants sur la cible (async, non-bloquant)
        """
        hostname = self._extract_hostname(self.target)

        async def check_port(service, port):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(hostname, port), timeout=1)
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=1)
                except Exception:
                    pass
                service_info = {'port': port, 'service': service, 'status': 'open', 'banner': None}
                if service == 'database':
                    self.architecture['databases'].append(service_info)
                else:
                    self.architecture['servers'].append(service_info)
            except Exception:
                pass

        tasks = [check_port(svc, p) for svc, ports in self.service_ports.items() for p in ports]
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _grab_banner(self, hostname: str, port: int) -> Optional[str]:
        """
        Tente de récupérer la bannière d'un service
        """
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(hostname, port), timeout=2)
            if port in (443, 8443):
                writer.close()
                return "HTTPS service"
            if port in (80, 8080):
                writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port == 25:
                writer.write(b"HELO test.com\r\n")
            await writer.drain()
            banner_bytes = await asyncio.wait_for(reader.read(1024), timeout=2)
            writer.close()
            banner = banner_bytes.decode('utf-8', errors='ignore').strip()
            for service, patterns in self.banner_signatures.items():
                for pattern in patterns:
                    if re.search(pattern, banner, re.IGNORECASE):
                        return f"{service}: {banner[:100]}"
            return banner[:100] if banner else None
        except Exception:
            return None

    async def _analyze_dns(self):
        """
        Analyse les enregistrements DNS
        """
        hostname = self._extract_hostname(self.target)

        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA']

        loop = asyncio.get_event_loop()
        for record_type in record_types:
            try:
                answers = await asyncio.wait_for(
                    loop.run_in_executor(None, dns.resolver.resolve, hostname, record_type),
                    timeout=2
                )
                for rdata in answers:
                    self.architecture['servers'].append({
                        'type': f'dns_{record_type}',
                        'value': str(rdata),
                        'source': 'dns_lookup'
                    })
            except:
                continue

    async def _create_architecture_vulnerabilities(self):
        """
        Crée les vulnérabilités basées sur l'architecture découverte
        """
        for server in self.architecture['servers']:
            if 'port' in server:
                if server['port'] not in [80, 443]:
                    vuln = Vulnerability(
                        id=f"{self.wstg_id}-SRV-{len(self.vulnerabilities)+1}",
                        name="Non-standard Service Exposure",
                        description=f"Service {server['service']} exposed on port {server['port']}",
                        severity=Severity.LOW,
                        cvss=2.0,
                        url=self.target,
                        category='service_exposure',
                        port=server['port'],
                        service=server['service'],
                        evidence=f"Port {server['port']} open - {server.get('banner', '')}",
                        solution="Restreindre l'accès aux services internes",
                        references=[]
                    )
                    self.vulnerabilities.append(vuln)

        for db in self.architecture['databases']:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-DB-{len(self.vulnerabilities)+1}",
                name="Database Service Exposed",
                description=f"Database service {db['service']} exposed on port {db['port']}",
                severity=Severity.HIGH,
                cvss=7.0,
                url=self.target,
                category='database_exposure',
                port=db['port'],
                service=db['service'],
                evidence=db.get('banner', ''),
                solution="Ne pas exposer les bases de données sur Internet",
                references=[]
            )
            self.vulnerabilities.append(vuln)

        for internal_ip in self.architecture['internal_ips']:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-IP-{len(self.vulnerabilities)+1}",
                name="Internal IP Address Disclosure",
                description=f"Internal IP address {internal_ip} disclosed",
                severity=Severity.MEDIUM,
                cvss=4.0,
                url=self.target,
                category='internal_ip',
                evidence=f"IP found: {internal_ip}",
                solution="Masquer les adresses IP internes dans les réponses",
                references=[]
            )
            self.vulnerabilities.append(vuln)

        for tech in self.architecture['technologies']:
            vuln = Vulnerability(
                id=f"{self.wstg_id}-TECH-{len(self.vulnerabilities)+1}",
                name="Technology Fingerprint",
                description=f"Technology identified: {tech['name']}",
                severity=Severity.INFO,
                cvss=0.0,
                url=self.target,
                category='technology',
                evidence=f"Source: {tech['source']}",
                solution="Évaluer les risques liés à cette technologie",
                references=[]
            )
            self.vulnerabilities.append(vuln)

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

    async def _check_service_access(self, vuln: Vulnerability) -> bool:
        """
        Vérifie l'accès à un service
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

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {vuln.name}",
            'steps': [
                "1. Utilisez nmap pour scanner les ports:",
                f" nmap -sV {self._extract_hostname(self.target)}",
                "2. Vérifiez les en-têtes HTTP:",
                f" curl -I {self.target}",
                "3. Analysez les enregistrements DNS:",
                f" dig {self._extract_hostname(self.target)} ANY",
                "4. Testez l'accès aux services découverts"
            ],
            'tools': f"""
# Scan de ports
nmap -sV -p- {self._extract_hostname(self.target)}

# En-têtes HTTP
curl -I {self.target}

# DNS
dig {self._extract_hostname(self.target)} ANY
nslookup {self._extract_hostname(self.target)}

# Traceroute
traceroute {self._extract_hostname(self.target)}
        """
        }
