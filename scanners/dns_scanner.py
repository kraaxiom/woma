# scanners/dns_scanner.py
"""
WOMA DNS Scanner - DNS enumeration and subdomain discovery
Version: Production 1.0
"""

import asyncio
import dns.resolver
import dns.reversename
import dns.query
import dns.zone
import socket
from typing import List, Dict, Set, Optional
from dataclasses import dataclass

from utils.logger import LoggerMixin
from config.paths import PAYLOADS_DIR
from core.exceptions import ScannerError

@dataclass
class DNSRecord:
    """Représentation d'un enregistrement DNS"""
    type: str
    name: str
    value: str
    ttl: int

@dataclass
class Subdomain:
    """Représentation d'un sous-domaine"""
    name: str
    ip: Optional[str] = None
    records: List[DNSRecord] = None

class DNSScanner(LoggerMixin):
    """
    Scanner DNS pour énumération et découverte
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.resolver = dns.resolver.Resolver()
        
        # Utiliser les DNS configurés
        dns_servers = config.get('network', {}).get('dns', '8.8.8.8,1.1.1.1').split(',')
        self.resolver.nameservers = [s.strip() for s in dns_servers]
        
        self.resolver.timeout = config.get('request', {}).get('timeout', 10)
        self.resolver.lifetime = config.get('request', {}).get('timeout', 10)
        
        # Wordlist de sous-domaines
        self.subdomain_wordlist = self._load_wordlist('subdomains.txt')
        
    def _load_wordlist(self, filename: str) -> List[str]:
        """Charge une wordlist"""
        wordlist_path = PAYLOADS_DIR / filename
        try:
            with open(wordlist_path, 'r') as f:
                return [line.strip() for line in f if line.strip()]
        except:
            # Liste par défaut
            return ['www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk', 
                    'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test', 
                    'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn', 
                    'ns3', 'mail2', 'new', 'mysql', 'old', 'lists', 'support', 'mobile', 
                    'mx', 'static', 'docs', 'beta', 'shop', 'sql', 'secure', 'demo', 
                    'cp', 'calendar', 'wiki', 'web', 'media', 'email', 'images', 'img', 
                    'download', 'dns', 'piwik', 'stats', 'analytics', 'stats']
    
    async def enumerate_subdomains(self, domain: str, use_wordlist: bool = True) -> List[Subdomain]:
        """
        Énumère les sous-domaines
        """
        self.logger.info(f"🔍 Enumerating subdomains for {domain}")
        
        subdomains = []
        
        # 1. DNS brute-force avec wordlist
        if use_wordlist:
            tasks = []
            for sub in self.subdomain_wordlist[:1000]:  # Limiter pour performance
                fqdn = f"{sub}.{domain}"
                tasks.append(self._check_subdomain(fqdn))
            
            results = await asyncio.gather(*tasks)
            subdomains.extend([r for r in results if r])
        
        # 2. Transfert de zone AXFR
        try:
            zone_subdomains = await self._attempt_zone_transfer(domain)
            subdomains.extend(zone_subdomains)
        except:
            pass
        
        # 3. Recherche de sous-domaines via DNS reverse
        # (à implémenter)
        
        self.logger.info(f"✅ Found {len(subdomains)} subdomains")
        return subdomains
    
    async def _check_subdomain(self, fqdn: str) -> Optional[Subdomain]:
        """
        Vérifie si un sous-domaine existe
        """
        try:
            answers = self.resolver.resolve(fqdn, 'A')
            ip = str(answers[0])
            records = []
            
            # Récupérer d'autres enregistrements
            for record_type in ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS']:
                try:
                    records_data = self.resolver.resolve(fqdn, record_type)
                    for rdata in records_data:
                        records.append(DNSRecord(
                            type=record_type,
                            name=fqdn,
                            value=str(rdata),
                            ttl=answers.rrset.ttl if hasattr(answers, 'rrset') else 0
                        ))
                except:
                    pass
            
            return Subdomain(name=fqdn, ip=ip, records=records)
            
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return None
        except Exception as e:
            self.logger.debug(f"Error checking {fqdn}: {e}")
            return None
    
    async def _attempt_zone_transfer(self, domain: str) -> List[Subdomain]:
        """
        Tente un transfert de zone AXFR
        """
        subdomains = []
        
        # Trouver les serveurs de noms
        try:
            ns_records = self.resolver.resolve(domain, 'NS')
            for ns in ns_records:
                ns_name = str(ns).rstrip('.')
                try:
                    # Résoudre l'IP du NS
                    ns_ip = str(self.resolver.resolve(ns_name, 'A')[0])
                    
                    # Tenter le transfert
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain))
                    
                    for name, node in zone.nodes.items():
                        fqdn = str(name) + '.' + domain if name != '@' else domain
                        subdomains.append(Subdomain(name=fqdn))
                        
                except Exception as e:
                    continue
                    
        except Exception as e:
            pass
            
        return subdomains
    
    async def get_records(self, domain: str, record_type: str = 'A') -> List[DNSRecord]:
        """
        Récupère les enregistrements DNS
        """
        records = []
        try:
            answers = self.resolver.resolve(domain, record_type)
            for rdata in answers:
                records.append(DNSRecord(
                    type=record_type,
                    name=domain,
                    value=str(rdata),
                    ttl=answers.rrset.ttl if hasattr(answers, 'rrset') else 0
                ))
        except Exception as e:
            self.logger.debug(f"Error getting {record_type} records for {domain}: {e}")
        
        return records
    
    async def reverse_lookup(self, ip: str) -> List[str]:
        """
        Recherche DNS inverse
        """
        try:
            addr = dns.reversename.from_address(ip)
            answers = self.resolver.resolve(addr, 'PTR')
            return [str(a) for a in answers]
        except:
            return []
    
    def get_manual_verification(self, subdomain: Subdomain) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle - {subdomain.name}",
            'steps': [
                f"1. Ping: ping {subdomain.name}",
                f"2. Curl: curl -I {subdomain.name}",
                f"3. Dig: dig {subdomain.name} ANY",
                f"4. Nslookup: nslookup {subdomain.name}",
                "5. Ouvrir dans le navigateur"
            ]
        }