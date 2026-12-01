# utils/dns_utils.py
"""
WOMA DNS Utilities - DNS lookup and enumeration tools
Version: Production 1.0
"""

import asyncio
import dns.resolver
import dns.reversename
import dns.query
import dns.zone
import dns.name
import socket
from typing import List, Dict, Optional, Set
from dataclasses import dataclass

from utils.logger import get_logger

logger = get_logger()

@dataclass
class DNSRecord:
    """Enregistrement DNS"""
    type: str
    name: str
    value: str
    ttl: int

class DNSUtils:
    """
    Utilitaires DNS
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.resolver = dns.resolver.Resolver()
        
        # Utiliser les DNS configurés
        dns_servers = config.get('network', {}).get('dns', '8.8.8.8,1.1.1.1').split(',')
        self.resolver.nameservers = [s.strip() for s in dns_servers]
        
        self.resolver.timeout = config.get('request', {}).get('timeout', 10)
        self.resolver.lifetime = config.get('request', {}).get('timeout', 10)
    
    async def resolve_a(self, domain: str) -> List[str]:
        """
        Résolution A (IPv4)
        """
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(domain, 'A')
            )
            return [str(r) for r in answers]
        except Exception as e:
            logger.debug(f"A record resolution failed for {domain}: {e}")
            return []
    
    async def resolve_aaaa(self, domain: str) -> List[str]:
        """
        Résolution AAAA (IPv6)
        """
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(domain, 'AAAA')
            )
            return [str(r) for r in answers]
        except Exception as e:
            logger.debug(f"AAAA record resolution failed for {domain}: {e}")
            return []
    
    async def resolve_mx(self, domain: str) -> List[Dict]:
        """
        Résolution MX (Mail Exchange)
        """
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(domain, 'MX')
            )
            return [{'exchange': str(r.exchange), 'preference': r.preference} for r in answers]
        except Exception as e:
            logger.debug(f"MX record resolution failed for {domain}: {e}")
            return []
    
    async def resolve_txt(self, domain: str) -> List[str]:
        """
        Résolution TXT
        """
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(domain, 'TXT')
            )
            return [''.join(r.strings) for r in answers]
        except Exception as e:
            logger.debug(f"TXT record resolution failed for {domain}: {e}")
            return []
    
    async def resolve_ns(self, domain: str) -> List[str]:
        """
        Résolution NS (Name Server)
        """
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(domain, 'NS')
            )
            return [str(r) for r in answers]
        except Exception as e:
            logger.debug(f"NS record resolution failed for {domain}: {e}")
            return []
    
    async def resolve_cname(self, domain: str) -> Optional[str]:
        """
        Résolution CNAME (Canonical Name)
        """
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(domain, 'CNAME')
            )
            return str(answers[0])
        except Exception as e:
            logger.debug(f"CNAME record resolution failed for {domain}: {e}")
            return None
    
    async def resolve_ptr(self, ip: str) -> Optional[str]:
        """
        Résolution PTR (Reverse DNS)
        """
        try:
            addr = dns.reversename.from_address(ip)
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(addr, 'PTR')
            )
            return str(answers[0])
        except Exception as e:
            logger.debug(f"PTR record resolution failed for {ip}: {e}")
            return None
    
    async def resolve_all(self, domain: str) -> Dict[str, List]:
        """
        Résolution de tous les types d'enregistrements
        """
        results = {}
        
        # A et AAAA
        results['A'] = await self.resolve_a(domain)
        results['AAAA'] = await self.resolve_aaaa(domain)
        
        # MX, TXT, NS
        results['MX'] = await self.resolve_mx(domain)
        results['TXT'] = await self.resolve_txt(domain)
        results['NS'] = await self.resolve_ns(domain)
        
        # CNAME
        cname = await self.resolve_cname(domain)
        if cname:
            results['CNAME'] = [cname]
        else:
            results['CNAME'] = []
        
        return results
    
    async def zone_transfer(self, domain: str) -> Optional[List[DNSRecord]]:
        """
        Tente un transfert de zone AXFR
        """
        records = []
        
        try:
            # Trouver les serveurs de noms
            ns_servers = await self.resolve_ns(domain)
            
            for ns in ns_servers:
                try:
                    # Résoudre l'IP du NS
                    ns_ip = await self.resolve_a(ns)
                    if not ns_ip:
                        continue
                    
                    # Tenter le transfert
                    zone = await asyncio.get_event_loop().run_in_executor(
                        None, lambda: dns.zone.from_xfr(dns.query.xfr(ns_ip[0], domain))
                    )
                    
                    for name, node in zone.nodes.items():
                        rdataset = node.rdatasets
                        for rds in rdataset:
                            for rdata in rds:
                                records.append(DNSRecord(
                                    type=dns.rdatatype.to_text(rds.rdtype),
                                    name=str(name) + '.' + domain if name != '@' else domain,
                                    value=str(rdata),
                                    ttl=rds.ttl
                                ))
                    
                    logger.info(f"Zone transfer successful from {ns}")
                    break
                    
                except Exception as e:
                    logger.debug(f"Zone transfer failed from {ns}: {e}")
                    continue
                    
        except Exception as e:
            logger.debug(f"Zone transfer failed: {e}")
        
        return records if records else None
    
    async def brute_force_subdomains(self, domain: str, wordlist: List[str]) -> List[str]:
        """
        Brute-force de sous-domaines
        """
        found = []
        tasks = []
        
        for sub in wordlist:
            fqdn = f"{sub}.{domain}"
            tasks.append(self._check_subdomain(fqdn))
        
        results = await asyncio.gather(*tasks)
        
        for fqdn, success in results:
            if success:
                found.append(fqdn)
        
        return found
    
    async def _check_subdomain(self, fqdn: str) -> tuple:
        """Vérifie si un sous-domaine existe"""
        try:
            await asyncio.get_event_loop().run_in_executor(
                None, lambda: self.resolver.resolve(fqdn, 'A')
            )
            return (fqdn, True)
        except:
            return (fqdn, False)
    
    async def get_spf(self, domain: str) -> Optional[str]:
        """
        Récupère l'enregistrement SPF
        """
        txt_records = await self.resolve_txt(domain)
        for txt in txt_records:
            if txt.startswith('v=spf1'):
                return txt
        return None
    
    async def get_dmarc(self, domain: str) -> Optional[str]:
        """
        Récupère l'enregistrement DMARC
        """
        dmarc_domain = f"_dmarc.{domain}"
        txt_records = await self.resolve_txt(dmarc_domain)
        for txt in txt_records:
            if txt.startswith('v=DMARC1'):
                return txt
        return None
    
    async def get_dkim(self, domain: str, selector: str = 'default') -> Optional[str]:
        """
        Récupère l'enregistrement DKIM
        """
        dkim_domain = f"{selector}._domainkey.{domain}"
        txt_records = await self.resolve_txt(dkim_domain)
        return txt_records[0] if txt_records else None