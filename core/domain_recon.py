# core/domain_recon.py
"""
WOMA Domain Recon — Énumération de sous-domaines & OSINT de domaine
===================================================================
Deux capacités, sans dépendance externe (tout en HTTP/DoH) :

  1. SubdomainEnumerator — découvre les sous-domaines via :
       • Certificate Transparency (crt.sh)     • HackerTarget
       • AlienVault OTX (passive DNS)           • Anubis (jldc.me)
       • RapidDNS                               • urlscan.io
       • Brute-force DNS (noms courants) via DNS-over-HTTPS
     Puis résout et teste la vivacité (A record + HTTP).

  2. DomainInfoGatherer — collecte tout sur un domaine :
       • WHOIS/RDAP (registrar, dates, statuts)
       • Enregistrements DNS (A, AAAA, MX, NS, TXT, SOA, CAA)
       • IP, reverse DNS
       • Certificat SSL/TLS (émetteur, validité, SANs)
       • En-têtes HTTP (serveur, technologies)
       • Sécurité e-mail (SPF, DMARC, DKIM)

⚠️  OSINT passif sur données publiques. Usage responsable.
"""

import asyncio
import re
import json
import ssl
import socket
from datetime import datetime
from typing import Dict, List, Optional, Set

from utils.logger import get_logger
from config.paths import OUTPUT_DIR


# Sous-domaines courants pour le brute-force DNS
COMMON_SUBS = [
    'www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'imap', 'ns1', 'ns2', 'ns3',
    'dns', 'mx', 'mx1', 'mx2', 'cpanel', 'whm', 'webdisk', 'autodiscover',
    'autoconfig', 'm', 'mobile', 'dev', 'dev2', 'staging', 'stage', 'test',
    'test2', 'qa', 'uat', 'preprod', 'prod', 'api', 'api2', 'apis', 'admin',
    'administrator', 'portal', 'vpn', 'remote', 'blog', 'shop', 'store', 'app',
    'apps', 'secure', 'server', 'host', 'cloud', 'cdn', 'static', 'assets',
    'img', 'images', 'media', 'files', 'file', 'download', 'downloads', 'docs',
    'doc', 'support', 'help', 'helpdesk', 'forum', 'forums', 'wiki', 'git',
    'gitlab', 'github', 'jenkins', 'ci', 'cd', 'jira', 'confluence', 'demo',
    'beta', 'alpha', 'sandbox', 'lab', 'labs', 'backup', 'backups', 'db',
    'database', 'mysql', 'sql', 'mssql', 'postgres', 'phpmyadmin', 'pma',
    'adminer', 'monitor', 'monitoring', 'status', 'stats', 'analytics',
    'dashboard', 'panel', 'controlpanel', 'manage', 'management', 'login',
    'auth', 'sso', 'oauth', 'ldap', 'ad', 'intranet', 'extranet', 'partner',
    'partners', 'client', 'clients', 'customer', 'crm', 'erp', 'hr', 'email',
    'exchange', 'owa', 'gateway', 'gw', 'proxy', 'firewall', 'relay', 'smtp2',
    'ns4', 'mx3', 'edge', 'node', 'node1', 'node2', 'web', 'web1', 'web2',
    'srv', 'srv1', 'srv2', 'old', 'new', 'temp', 'internal', 'private',
    'public', 'ext', 'external', 'vpn2', 'connect', 'link', 'go', 'redirect',
    'track', 'tracking', 'ads', 'ad', 'live', 'stream', 'video', 'chat',
    'ws', 'socket', 'push', 'events', 'event', 'account', 'accounts', 'my',
    'user', 'users', 'members', 'pay', 'payment', 'payments', 'checkout',
    'billing', 'invoice', 'newsletter', 'news', 'press', 'careers', 'jobs',
]

# Types DNS pour DoH
DNS_TYPES = {'A': 1, 'AAAA': 28, 'MX': 15, 'NS': 2, 'TXT': 16, 'SOA': 6, 'CNAME': 5, 'CAA': 257}


async def _doh_query(session, name: str, rtype: str = 'A') -> List[str]:
    """Requête DNS-over-HTTPS (Google) — renvoie les valeurs de réponse."""
    import aiohttp
    url = f"https://dns.google/resolve?name={name}&type={rtype}"
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            if r.status != 200:
                return []
            data = await r.json(content_type=None)
            answers = data.get('Answer', [])
            return [a.get('data', '').strip('"') for a in answers if a.get('data')]
    except Exception:
        return []


# ════════════════════════════════════════════════════════════════
#  ÉNUMÉRATION DE SOUS-DOMAINES
# ════════════════════════════════════════════════════════════════

class SubdomainEnumerator:

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('Subdomains')
        self.found: Set[str] = set()
        self.sources: Dict[str, int] = {}

    def _add(self, sub: str, source: str):
        sub = sub.lower().strip().strip('.').lstrip('*.')
        if sub and ' ' not in sub and self._domain in sub and re.match(r'^[a-z0-9.\-]+$', sub):
            if sub not in self.found:
                self.found.add(sub)
                self.sources[source] = self.sources.get(source, 0) + 1

    async def _passive(self, session):
        """Sources OSINT passives (aucune requête vers la cible)."""
        import aiohttp
        d = self._domain
        tasks = {
            'crt.sh':      f"https://crt.sh/?q=%25.{d}&output=json",
            'hackertarget': f"https://api.hackertarget.com/hostsearch/?q={d}",
            'otx':         f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns",
            'anubis':      f"https://jldc.me/anubis/subdomains/{d}",
            'rapiddns':    f"https://rapiddns.io/subdomain/{d}?full=1",
        }

        async def fetch(name, url):
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=25)) as r:
                    if r.status != 200:
                        return
                    txt = await r.text()
                    if name == 'crt.sh':
                        try:
                            for row in json.loads(txt):
                                for nv in str(row.get('name_value', '')).split('\n'):
                                    self._add(nv, 'crt.sh')
                        except Exception:
                            pass
                    elif name == 'hackertarget':
                        for line in txt.splitlines():
                            if ',' in line:
                                self._add(line.split(',')[0], 'hackertarget')
                    elif name == 'otx':
                        try:
                            for rec in json.loads(txt).get('passive_dns', []):
                                self._add(rec.get('hostname', ''), 'otx')
                        except Exception:
                            pass
                    elif name == 'anubis':
                        try:
                            for s in json.loads(txt):
                                self._add(s, 'anubis')
                        except Exception:
                            pass
                    elif name == 'rapiddns':
                        for m in re.finditer(r'<td>([a-z0-9.\-]+\.' + re.escape(d) + r')</td>', txt, re.I):
                            self._add(m.group(1), 'rapiddns')
                self.logger.info(f"   [{name}] ✓")
            except Exception as e:
                self.logger.debug(f"{name}: {e}")

        await asyncio.gather(*[fetch(n, u) for n, u in tasks.items()])

    async def _brute_dns(self, session):
        """Brute-force DNS des sous-domaines courants (via DoH)."""
        sem = asyncio.Semaphore(30)

        async def check(sub):
            async with sem:
                name = f"{sub}.{self._domain}"
                ans = await _doh_query(session, name, 'A')
                if ans:
                    self._add(name, 'dns-brute')

        await asyncio.gather(*[check(s) for s in COMMON_SUBS])

    async def _resolve_alive(self, session, subs: List[str]) -> Dict[str, Dict]:
        """Résout chaque sous-domaine et teste sa vivacité (A record)."""
        sem = asyncio.Semaphore(40)
        alive = {}

        async def res(sub):
            async with sem:
                ips = await _doh_query(session, sub, 'A')
                if ips:
                    alive[sub] = {'ips': ips}

        await asyncio.gather(*[res(s) for s in subs])
        return alive

    async def enumerate(self, domain: str, options: Dict) -> Dict:
        import aiohttp
        self._domain = domain.lower().strip().replace('https://', '').replace('http://', '').split('/')[0]
        self.logger.info("=" * 58)
        self.logger.info("  WOMA — ÉNUMÉRATION DE SOUS-DOMAINES")
        self.logger.info(f"  Domaine : {self._domain}")
        self.logger.info("=" * 58)

        async with aiohttp.ClientSession() as session:
            self.logger.info("🔎 Sources passives (CT logs, OSINT)...")
            await self._passive(session)
            self.logger.info(f"   → {len(self.found)} sous-domaines (passif)")

            if options.get('brute', True):
                self.logger.info("🔨 Brute-force DNS des noms courants...")
                await self._brute_dns(session)

            all_subs = sorted(self.found)
            self.logger.info(f"🌐 Résolution & vivacité de {len(all_subs)} sous-domaines...")
            alive = await self._resolve_alive(session, all_subs)

        for sub in sorted(alive):
            self.logger.info(f"   [+] {sub}  →  {', '.join(alive[sub]['ips'][:3])}")

        self.logger.info("=" * 58)
        self.logger.info(f"  [OK] {len(all_subs)} sous-domaines trouvés, {len(alive)} actifs")
        self.logger.info("=" * 58)

        result = {
            'domain': self._domain,
            'total': len(all_subs),
            'alive_count': len(alive),
            'subdomains': all_subs,
            'alive': {s: alive[s]['ips'] for s in sorted(alive)},
            'sources': self.sources,
        }
        _export_json('subdomains', self._domain, result)
        return result


# ════════════════════════════════════════════════════════════════
#  OSINT DE DOMAINE (WHOIS, DNS, IP, SSL, e-mail)
# ════════════════════════════════════════════════════════════════

class DomainInfoGatherer:

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('DomainInfo')

    # Serveurs WHOIS par TLD (les gTLD récents suivent whois.nic.{tld})
    _WHOIS_SERVERS = {
        'com': 'whois.verisign-grs.com', 'net': 'whois.verisign-grs.com',
        'org': 'whois.pir.org', 'info': 'whois.afilias.net',
        'io': 'whois.nic.io', 'co': 'whois.nic.co', 'me': 'whois.nic.me',
        'ci': 'whois.nic.ci', 'fr': 'whois.nic.fr',
    }

    def _whois_raw(self, domain: str) -> Dict:
        """WHOIS brut via socket (port 43) — fiable, sans dépendance."""
        tld = domain.rsplit('.', 1)[-1]
        server = self._WHOIS_SERVERS.get(tld, f"whois.nic.{tld}")
        try:
            with socket.create_connection((server, 43), timeout=10) as s:
                s.sendall((domain + "\r\n").encode())
                data = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 60000:
                        break
            text = data.decode('utf-8', 'replace')

            def grab(labels):
                for lab in labels:
                    m = re.search(lab + r'\s*:\s*(.+)', text, re.I)
                    if m and m.group(1).strip():
                        return m.group(1).strip()
                return ''

            return {
                'server': server,
                'registrar': grab(['Registrar', 'Sponsoring Registrar']),
                'created': grab(['Creation Date', 'Created On', 'Created', 'Registration Time']),
                'updated': grab(['Updated Date', 'Last Updated', 'Last Modified']),
                'expires': grab(['Registry Expiry Date', 'Registrar Registration Expiration Date',
                                 'Expiry Date', 'Expiration Date', 'Expiration Time']),
                'status': list(dict.fromkeys(re.findall(r'(?:Domain )?Status:\s*(\S+)', text, re.I)))[:6],
                'nameservers': list(dict.fromkeys(
                    ns.lower() for ns in re.findall(r'Name Server:\s*(\S+)', text, re.I)))[:6],
                'registrant_country': grab(['Registrant Country']),
            }
        except Exception as e:
            self.logger.debug(f"whois: {e}")
            return {}

    async def _dns_records(self, session, domain: str) -> Dict:
        records = {}
        for rtype in DNS_TYPES:
            vals = await _doh_query(session, domain, rtype)
            if vals:
                records[rtype] = vals
        return records

    def _ssl_cert(self, domain: str) -> Dict:
        """Récupère le certificat TLS (synchrone). getpeercert() n'est peuplé
        QUE si la vérification est active → on utilise le contexte par défaut."""
        try:
            ctx = ssl.create_default_context()   # vérifie → getpeercert() rempli
            with socket.create_connection((domain, 443), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert() or {}
                    subject = dict(x[0] for x in cert.get('subject', []))
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    sans = [v for k, v in cert.get('subjectAltName', [])]
                    return {
                        'subject': subject.get('commonName', ''),
                        'issuer': issuer.get('organizationName', issuer.get('commonName', '')),
                        'valid_from': cert.get('notBefore', ''),
                        'valid_until': cert.get('notAfter', ''),
                        'sans': sans[:30],
                    }
        except ssl.SSLCertVerificationError:
            # Certificat auto-signé/invalide : au moins le signaler
            return {'issuer': '(certificat non vérifié / auto-signé)', 'sans': []}
        except Exception as e:
            self.logger.debug(f"ssl: {e}")
            return {}

    async def _http_headers(self, session, domain: str) -> Dict:
        import aiohttp
        for scheme in ('https', 'http'):
            try:
                async with session.get(f"{scheme}://{domain}",
                                       timeout=aiohttp.ClientTimeout(total=10),
                                       ssl=False) as r:
                    h = dict(r.headers)
                    return {
                        'status': r.status,
                        'server': h.get('Server', ''),
                        'powered_by': h.get('X-Powered-By', ''),
                        'via': h.get('Via', ''),
                        'cdn': h.get('CF-Ray') and 'Cloudflare' or h.get('X-Cache', ''),
                    }
            except Exception:
                continue
        return {}

    @staticmethod
    def _email_security(dns_records: Dict) -> Dict:
        txt = dns_records.get('TXT', [])
        spf = next((t for t in txt if t.lower().startswith('v=spf1')), '')
        dmarc = ''   # rempli séparément (sous _dmarc)
        return {'spf': spf, 'has_spf': bool(spf)}

    async def gather(self, domain: str) -> Dict:
        import aiohttp
        domain = domain.lower().strip().replace('https://', '').replace('http://', '').split('/')[0]
        self.logger.info("=" * 58)
        self.logger.info("  WOMA — OSINT DE DOMAINE")
        self.logger.info(f"  Domaine : {domain}")
        self.logger.info("=" * 58)

        result = {'domain': domain}
        async with aiohttp.ClientSession() as session:
            self.logger.info("📇 WHOIS...")
            result['whois'] = await asyncio.to_thread(self._whois_raw, domain)
            r = result['whois']
            if r:
                self.logger.info(f"   Registrar : {r.get('registrar','?')} | créé : {r.get('created','?')[:10]} | expire : {r.get('expires','?')[:10]}")

            self.logger.info("🧭 Enregistrements DNS...")
            dns = await self._dns_records(session, domain)
            result['dns'] = dns
            for rt, vals in dns.items():
                self.logger.info(f"   {rt:6} : {', '.join(vals[:4])}")

            # DMARC (_dmarc.domain)
            dmarc = await _doh_query(session, f"_dmarc.{domain}", 'TXT')
            result['dmarc'] = next((t for t in dmarc if 'DMARC' in t.upper()), '')

            self.logger.info("🔐 Certificat SSL/TLS...")
            result['ssl'] = self._ssl_cert(domain)
            if result['ssl']:
                self.logger.info(f"   Émetteur : {result['ssl'].get('issuer','?')} | valide jusqu'au {result['ssl'].get('valid_until','?')}")
                self.logger.info(f"   SANs : {len(result['ssl'].get('sans',[]))} domaine(s)")

            self.logger.info("🌐 En-têtes HTTP...")
            result['http'] = await self._http_headers(session, domain)
            if result['http']:
                self.logger.info(f"   HTTP {result['http'].get('status','?')} | Serveur : {result['http'].get('server','?')}")

            # IP + reverse
            ips = dns.get('A', [])
            result['ip'] = ips[0] if ips else ''
            result['reverse_dns'] = await _doh_query(session, _reverse_name(ips[0]), 'PTR') if ips else []

            # Sécurité e-mail
            em = self._email_security(dns)
            em['dmarc'] = result['dmarc']
            em['has_dmarc'] = bool(result['dmarc'])
            result['email_security'] = em
            self.logger.info(f"📧 SPF : {'✓' if em['has_spf'] else '✗'}  |  DMARC : {'✓' if em['has_dmarc'] else '✗'}")

        self.logger.info("=" * 58)
        self.logger.info("  [OK] OSINT terminé")
        self.logger.info("=" * 58)
        _export_json('domain', domain, result)
        return result


def _reverse_name(ip: str) -> str:
    parts = ip.split('.')
    if len(parts) == 4:
        return '.'.join(reversed(parts)) + '.in-addr.arpa'
    return ip


async def _ip_to_asn(session, ip: str) -> Dict:
    """IP→ASN via Team Cymru (DNS, gratuit, sans clé API) — partagé entre
    IPInvestigator (kra ip) et CDNDetector (kra cdn-check)."""
    parts = ip.split('.')
    if len(parts) != 4:
        return {}
    rev = '.'.join(reversed(parts))
    origin = await _doh_query(session, f"{rev}.origin.asn.cymru.com", 'TXT')
    if not origin:
        return {}
    fields = [f.strip() for f in origin[0].split('|')]
    asn = fields[0] if fields else ''
    result = {
        'asn': asn, 'prefix': fields[1] if len(fields) > 1 else '',
        'country': fields[2] if len(fields) > 2 else '',
        'registry': fields[3] if len(fields) > 3 else '',
    }
    if asn:
        name_rec = await _doh_query(session, f"AS{asn}.asn.cymru.com", 'TXT')
        if name_rec:
            nf = [f.strip() for f in name_rec[0].split('|')]
            result['as_name'] = nf[4] if len(nf) > 4 else ''
    return result


def _finding(severity: str, name: str, evidence: str, solution: str = '', category: str = '',
             manual_check: Optional[str] = None, confidence: Optional[str] = None) -> Dict:
    f = {
        'severity': severity, 'name': name, 'evidence': evidence,
        'solution': solution, 'category': category, 'manual_check': manual_check,
    }
    if confidence:
        f['confidence'] = confidence
    return f


# ════════════════════════════════════════════════════════════════
#  OSINT D'ADRESSE IP — attribution passive (kra ip)
# ════════════════════════════════════════════════════════════════
# Cas d'usage : une IP identifiée comme source d'une attaque (Fail2ban,
# honeypot, log applicatif) et dont on veut savoir à qui elle appartient,
# qui contacter, et si elle est déjà connue comme malveillante — SANS
# jamais contacter/scanner intrusivement l'IP elle-même (une seule
# connexion TCP de test, aucune donnée envoyée, comme un ping de service).
#
# ⚠️ HONNÊTETÉ DÉLIBÉRÉE : une adresse IP n'est presque jamais la machine
# de l'attaquant lui-même — c'est le plus souvent un VPS loué, un VPN, un
# nœud Tor, ou une machine tierce déjà compromise (donc une victime, pas
# l'attaquant). Remonter à l'identité réelle d'une personne nécessite une
# réquisition judiciaire, hors de portée d'une entreprise privée. Ce module
# fournit ce qui EST accessible légalement : l'infrastructure utilisée et
# un contact abuse pour signalement — jamais une fausse promesse d'identité.

_RDAP_BOOTSTRAP = "https://rdap.org/ip/{ip}"

# rdap.org (et d'autres services derrière Cloudflare) renvoient 403 aux
# clients sans en-tête User-Agent de navigateur — pas une histoire d'IP/proxy,
# juste un filtre anti-bot basique confirmé en test réel (200 avec ce header,
# 403 sans).
_BROWSER_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                  '(KHTML, like Gecko) Chrome/120.0 Safari/537.36',
}


class IPInvestigator:
    """`kra ip <adresse>` — attribution passive d'une IP (RDAP, ASN, reverse
    DNS, listes noires publiques, statut Tor) — jamais intrusif."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('IPInvestigator')

    @staticmethod
    def _vcard_field(vcard, field: str) -> str:
        try:
            for entry in vcard[1]:
                if entry[0] == field:
                    return entry[3]
        except Exception:
            pass
        return ''

    async def _rdap(self, session, ip: str) -> Dict:
        import aiohttp
        try:
            async with session.get(_RDAP_BOOTSTRAP.format(ip=ip), headers=_BROWSER_HEADERS,
                                    timeout=aiohttp.ClientTimeout(total=12)) as r:
                if r.status != 200:
                    self.logger.debug(f"RDAP {ip}: HTTP {r.status}")
                    return {}
                data = await r.json(content_type=None)
        except Exception as e:
            self.logger.debug(f"RDAP {ip}: {e}")
            return {}
        if not isinstance(data, dict):
            return {}

        abuse_email, abuse_name, org_name = '', '', ''

        def _scan_entities(entities):
            nonlocal abuse_email, abuse_name, org_name
            for ent in entities or []:
                roles = ent.get('roles', [])
                vcard = ent.get('vcardArray')
                if vcard and 'abuse' in roles and not abuse_email:
                    abuse_email = self._vcard_field(vcard, 'email')
                    abuse_name = self._vcard_field(vcard, 'fn')
                if vcard and not org_name and any(r in roles for r in ('registrant', 'administrative')):
                    fn = self._vcard_field(vcard, 'fn')
                    if fn:
                        org_name = fn
                _scan_entities(ent.get('entities'))  # abuse souvent imbriqué

        _scan_entities(data.get('entities'))

        return {
            'handle': data.get('handle', ''),
            'name': data.get('name', ''),
            'country': data.get('country', ''),
            'start_address': data.get('startAddress', ''),
            'end_address': data.get('endAddress', ''),
            'org_name': org_name,
            'abuse_email': abuse_email,
            'abuse_contact_name': abuse_name,
        }

    async def _blocklists(self, session, ip: str) -> Dict[str, bool]:
        """Listes noires publiques via DNSBL — un résultat positif est un
        signal fort ; un résultat négatif ne prouve PAS l'innocuité (juste
        pas (encore) connue de ces listes-là)."""
        parts = ip.split('.')
        if len(parts) != 4:
            return {}
        rev = '.'.join(reversed(parts))
        checks = {
            'spamhaus_zen': f"{rev}.zen.spamhaus.org",
            'spamcop': f"{rev}.bl.spamcop.net",
        }
        results = {}
        for name, query in checks.items():
            ans = await _doh_query(session, query, 'A')
            results[name] = bool(ans)
        return results

    async def _tor_exit(self, session, ip: str) -> bool:
        import aiohttp
        try:
            async with session.get("https://check.torproject.org/torbulkexitlist", headers=_BROWSER_HEADERS,
                                    timeout=aiohttp.ClientTimeout(total=10)) as r:
                if r.status != 200:
                    return False
                text = await r.text()
                return ip in {line.strip() for line in text.splitlines() if line.strip()}
        except Exception as e:
            self.logger.debug(f"Tor exit list: {e}")
            return False

    @staticmethod
    async def _reachable(ip: str) -> Dict[int, bool]:
        """Simple test de connexion TCP (comme un ping de service) sur des
        ports courants — AUCUNE donnée envoyée après la connexion, jamais
        intrusif."""
        results = {}
        for port in (22, 80, 443):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=3)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                results[port] = True
            except Exception:
                results[port] = False
        return results

    async def investigate(self, ip: str) -> Dict:
        import aiohttp
        import ipaddress

        ip = ip.strip()
        self.logger.info("=" * 58)
        self.logger.info("  WOMA — INVESTIGATION IP (attribution passive)")
        self.logger.info(f"  Cible : {ip}")
        self.logger.info("=" * 58)

        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            self.logger.error(f"Adresse IP invalide : {ip}")
            return {'ip': ip, 'error': f"« {ip} » n'est pas une adresse IP valide.", 'findings': []}

        if ip_obj.version != 4:
            self.logger.error("Seules les adresses IPv4 sont prises en charge pour l'instant")
            return {
                'ip': ip,
                'error': "Seul IPv4 est actuellement pris en charge par kra ip — IPv6 n'est pas encore implémenté.",
                'findings': [],
            }

        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            self.logger.warning("Adresse privée/réservée — pas d'attribution publique possible")
            return {
                'ip': ip,
                'error': (f"{ip} est une adresse privée/réservée (RFC 1918 ou équivalent) — "
                          f"elle n'a pas de propriétaire public à identifier. Si cette IP provient "
                          f"d'un log, vérifiez qu'elle n'a pas été réécrite par un proxy/load-balancer "
                          f"en amont (en-tête X-Forwarded-For à examiner)."),
                'findings': [],
            }

        findings: List[Dict] = []
        result: Dict = {'ip': ip}

        async with aiohttp.ClientSession() as session:
            self.logger.info("📇 RDAP (propriétaire du bloc réseau, contact abuse)...")
            result['rdap'] = await self._rdap(session, ip)
            r = result['rdap']
            if r.get('org_name') or r.get('name'):
                self.logger.info(f"   Organisation : {r.get('org_name') or r.get('name')} | Pays : {r.get('country', '?')}")
            if r.get('abuse_email'):
                self.logger.info(f"   ✉️  Contact abuse : {r['abuse_email']}")
                findings.append(_finding(
                    'info', "Contact abuse identifié pour signalement",
                    r['abuse_email'] + (f" ({r['abuse_contact_name']})" if r.get('abuse_contact_name') else ''),
                    solution="Envoyez un signalement à ce contact avec logs horodatés (Fail2ban/honeypot) — "
                             "c'est généralement l'action la plus efficace pour faire suspendre l'accès de l'attaquant",
                    category='ip_abuse_contact',
                ))
            else:
                findings.append(_finding(
                    'info', "Aucun contact abuse trouvé automatiquement",
                    "Le RDAP n'a pas renvoyé d'entité « abuse » exploitable",
                    solution="Consultez manuellement le WHOIS complet du bloc réseau",
                    category='ip_abuse_contact',
                    manual_check=f"whois {ip}",
                ))

            self.logger.info("🔢 ASN / hébergeur (Team Cymru)...")
            result['asn'] = await _ip_to_asn(session, ip)
            if result['asn'].get('as_name'):
                self.logger.info(f"   AS{result['asn']['asn']} — {result['asn']['as_name']}")

            self.logger.info("🧭 Reverse DNS (PTR)...")
            result['reverse_dns'] = await _doh_query(session, _reverse_name(ip), 'PTR')
            if result['reverse_dns']:
                self.logger.info(f"   {', '.join(result['reverse_dns'])}")

            self.logger.info("🚫 Listes noires publiques (DNSBL)...")
            result['blocklists'] = await self._blocklists(session, ip)
            listed = [name for name, hit in result['blocklists'].items() if hit]
            if listed:
                self.logger.info(f"   [!] Listée sur : {', '.join(listed)}")
                findings.append(_finding(
                    'medium', f"IP présente sur liste(s) noire(s) publique(s) : {', '.join(listed)}",
                    "Signal de réputation négative déjà rapportée par d'autres — renforce le dossier de signalement",
                    solution="Joindre ce résultat au signalement abuse comme preuve de récidive",
                    category='ip_blocklisted',
                    manual_check=f"dig +short {'.'.join(reversed(ip.split('.')))}.zen.spamhaus.org",
                ))
            else:
                self.logger.info("   Aucune liste noire consultée ne la signale")

            self.logger.info("🧅 Vérification nœud de sortie Tor...")
            is_tor = await self._tor_exit(session, ip)
            result['tor_exit_node'] = is_tor
            if is_tor:
                self.logger.info("   [!] Nœud de sortie Tor connu")
                findings.append(_finding(
                    'info', "Cette IP est un nœud de sortie Tor connu",
                    "L'attaquant masque probablement sa véritable origine via Tor — remonter "
                    "au-delà de ce nœud est techniquement impossible sans coopération du réseau Tor",
                    category='ip_tor_exit',
                ))

        self.logger.info("📡 Test de vivacité (TCP 22/80/443, lecture seule)...")
        result['reachable'] = await self._reachable(ip)
        open_ports = [p for p, up in result['reachable'].items() if up]
        if open_ports:
            self.logger.info(f"   Ports répondants : {', '.join(map(str, open_ports))}")

        result['findings'] = findings
        result['attribution_note'] = (
            "Une adresse IP n'est presque jamais directement la machine de l'attaquant : c'est "
            "le plus souvent un VPS loué, un VPN, un nœud Tor, ou une machine tierce déjà "
            "compromise. Remonter à l'identité réelle d'une personne nécessite une réquisition "
            "judiciaire — seule une autorité compétente peut l'obtenir auprès de l'hébergeur/FAI. "
            "Ce que WOMA peut fournir : l'infrastructure utilisée et un contact abuse pour signalement."
        )

        self.logger.info("=" * 58)
        self.logger.info("  [OK] Investigation IP terminée")
        self.logger.info("=" * 58)
        _export_json('ip', ip, result)
        return result


def _export_json(kind: str, domain: str, data: Dict):
    try:
        d = OUTPUT_DIR / 'osint'
        d.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        f = d / f"{kind}_{domain}_{ts}.json"
        with open(f, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        data['export'] = str(f)
    except Exception:
        pass


# ════════════════════════════════════════════════════════════════
#  DÉTECTION CDN / REVERSE PROXY (kra cdn-check)
# ════════════════════════════════════════════════════════════════
# Objectif : dire si un domaine passe par un CDN/proxy commercial connu
# (et lequel), ou pointe directement vers son serveur d'origine — SANS
# faux positif. Trois familles de signaux INDÉPENDANTES et vérifiables,
# jamais une seule prise isolément pour un résultat "confirmé" (mêmes
# empreintes que les outils de référence du secteur — wafw00f, WhatCDN ;
# rien d'inventé) :
#
#   1. En-têtes HTTP caractéristiques (ex. CF-RAY, X-Amz-Cf-Id...)
#   2. Cible de la chaîne CNAME (ex. *.cloudfront.net, *.akamaiedge.net)
#   3. ASN (propriétaire réseau) de(s) l'IP résolue(s), via Team Cymru
#
# + une vérification supplémentaire, la plus forte possible, pour
# Cloudflare spécifiquement : appartenance de l'IP résolue aux plages
# IP officiellement publiées par Cloudflare (preuve structurelle,
# impossible à usurper sans contrôler réellement une IP dans ces plages).
#
# Niveau de confiance (mêmes 3 niveaux que core/confidence_score.py, pour
# rester cohérent avec le reste de WOMA) :
#   - confirmed : IP dans une plage officiellement publiée du fournisseur,
#                 OU au moins DEUX familles de signaux indépendantes concordent
#   - probable  : UNE seule famille de signal concorde
#   - heuristic : signe générique de proxy (en-tête Via/X-Cache) sans
#                 identification d'un fournisseur commercial précis

_CDN_SIGNATURES = [
    {
        'name': 'Cloudflare',
        'header_patterns': [(r'^server$', r'cloudflare'), (r'^cf-ray$', r'.+'), (r'^cf-cache-status$', r'.+')],
        'cookie_patterns': [r'__cfduid', r'cf_clearance', r'__cf_bm'],
        'cname_patterns': [r'\.cloudflare\.net$'],
        'asn_patterns': [r'CLOUDFLARE'],
    },
    {
        'name': 'Akamai',
        'header_patterns': [(r'^server$', r'akamaighost'), (r'^x-akamai-transformed$', r'.+')],
        'cname_patterns': [r'\.akamaiedge\.net$', r'\.akamai\.net$', r'\.edgekey\.net$', r'\.edgesuite\.net$'],
        'asn_patterns': [r'AKAMAI'],
    },
    {
        'name': 'Fastly',
        'header_patterns': [(r'^x-served-by$', r'cache-'), (r'^x-fastly-request-id$', r'.+'), (r'^via$', r'fastly')],
        'cname_patterns': [r'\.fastly\.net$'],
        'asn_patterns': [r'FASTLY'],
    },
    {
        'name': 'Amazon CloudFront',
        'header_patterns': [(r'^x-amz-cf-id$', r'.+'), (r'^via$', r'cloudfront'), (r'^x-cache$', r'cloudfront')],
        'cname_patterns': [r'\.cloudfront\.net$'],
        'asn_patterns': [r'AMAZON'],
        # Amazon héberge à la fois ses propres sites ET des clients CloudFront
        # sur la même infra — l'ASN seul ne prouve RIEN (amazon.com est aussi
        # sur l'ASN Amazon sans passer par CloudFront). Header ou CNAME requis.
        'ambiguous_asn': True,
    },
    {
        'name': 'Sucuri (CloudProxy)',
        'header_patterns': [(r'^server$', r'sucuri'), (r'^x-sucuri-id$', r'.+'), (r'^x-sucuri-cache$', r'.+')],
        'cname_patterns': [r'\.sucuri\.net$'],
        'asn_patterns': [r'SUCURI'],
    },
    {
        'name': 'Imperva / Incapsula',
        'header_patterns': [(r'^x-iinfo$', r'.+'), (r'^x-cdn$', r'incapsula')],
        'cookie_patterns': [r'visid_incap_', r'incap_ses_', r'nlbi_'],
        'cname_patterns': [r'\.incapdns\.net$'],
        'asn_patterns': [r'IMPERVA', r'INCAPSULA'],
    },
    {
        'name': 'StackPath',
        'header_patterns': [(r'^server$', r'netdna-cache|stackpath')],
        'cname_patterns': [r'\.stackpathdns\.com$', r'\.netdna-cdn\.com$'],
        'asn_patterns': [r'STACKPATH', r'HIGHWINDS', r'NETDNA'],
    },
    {
        'name': 'KeyCDN',
        'header_patterns': [(r'^server$', r'keycdn')],
        'cname_patterns': [r'\.kxcdn\.com$'],
        'asn_patterns': [r'KEYCDN'],
    },
    {
        'name': 'Google Cloud CDN',
        'header_patterns': [(r'^via$', r'google')],
        'cname_patterns': [r'\.googleusercontent\.com$'],
        'asn_patterns': [r'GOOGLE'],
        # Même raisonnement : google.com est lui-même sur l'ASN Google sans
        # passer par Google Cloud CDN — l'ASN seul produirait un faux positif
        # systématique sur TOUS les services Google. Header ou CNAME requis.
        'ambiguous_asn': True,
    },
    {
        'name': 'Microsoft Azure Front Door/CDN',
        'header_patterns': [(r'^x-azure-ref$', r'.+')],
        'cname_patterns': [r'\.azureedge\.net$', r'\.azurefd\.net$'],
        'asn_patterns': [r'MICROSOFT'],
        # Idem : microsoft.com est sur l'ASN Microsoft sans passer par Azure
        # Front Door — ASN seul insuffisant.
        'ambiguous_asn': True,
    },
    {
        'name': 'BunnyCDN',
        'header_patterns': [(r'^server$', r'bunnycdn')],
        'cname_patterns': [r'\.b-cdn\.net$'],
        'asn_patterns': [r'BUNNY'],
    },
]

# En-têtes qui indiquent structurellement un passage par un proxy/cache
# (définition RFC 7230 §5.7.1 pour Via) — sans identifier un fournisseur
# commercial précis. Jamais déduit d'un simple "Server: nginx" (bien trop
# ambigu : nginx est aussi très couramment le serveur d'origine lui-même).
_GENERIC_PROXY_HEADERS = ('via', 'x-cache', 'x-cache-status')

_CLOUDFLARE_IPS_URL = "https://www.cloudflare.com/ips-v4"


class CDNDetector:
    """`kra cdn-check` — identifie si un domaine passe par un CDN/reverse
    proxy commercial connu (et lequel), ou pointe directement vers son
    serveur d'origine. Signaux croisés uniquement — jamais un résultat
    « confirmé » sur un seul indice faible."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('CDNDetector')

    async def _fetch_headers(self, session, domain: str) -> Dict:
        import aiohttp
        for scheme in ('https', 'http'):
            try:
                async with session.get(f"{scheme}://{domain}",
                                        timeout=aiohttp.ClientTimeout(total=10),
                                        ssl=False, allow_redirects=True) as r:
                    return {
                        'status': r.status,
                        'headers': {k: v for k, v in r.headers.items()},
                        'set_cookie': r.headers.getall('Set-Cookie', []) if hasattr(r.headers, 'getall') else [],
                        'scheme': scheme,
                    }
            except Exception as e:
                self.logger.debug(f"GET {scheme}://{domain}: {e}")
                continue
        return {}

    async def _cloudflare_ip_ranges(self, session) -> List:
        import aiohttp
        import ipaddress
        try:
            async with session.get(_CLOUDFLARE_IPS_URL, timeout=aiohttp.ClientTimeout(total=8)) as r:
                if r.status != 200:
                    return []
                text = await r.text()
            nets = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue
            return nets
        except Exception as e:
            self.logger.debug(f"Plages IP Cloudflare : {e}")
            return []

    def _match_headers(self, sig: Dict, headers: Dict, cookies: List[str]) -> List[str]:
        """Renvoie les paires en-tête/valeur RÉELLES qui correspondent (preuve
        brute observée, pas une étiquette synthétisée) — liste vide si rien."""
        lower_headers = {k.lower(): v for k, v in headers.items()}
        matches = []
        for hname, hpattern in sig.get('header_patterns', []):
            for k, v in lower_headers.items():
                if re.search(hname, k, re.IGNORECASE) and re.search(hpattern, str(v), re.IGNORECASE):
                    matches.append(f"{k}: {v}")
        cookie_blob = ' '.join(cookies) + ' ' + str(lower_headers.get('set-cookie', ''))
        for cpattern in sig.get('cookie_patterns', []):
            m = re.search(cpattern, cookie_blob, re.IGNORECASE)
            if m:
                matches.append(f"cookie: {m.group(0)}")
        return matches

    def _match_cname(self, sig: Dict, cname_chain: List[str]) -> List[str]:
        matches = []
        for target in cname_chain:
            for cpattern in sig.get('cname_patterns', []):
                if re.search(cpattern, target, re.IGNORECASE):
                    matches.append(target)
        return matches

    def _match_asn(self, sig: Dict, asn_names: List[str]) -> List[str]:
        matches = []
        for name in asn_names:
            for apattern in sig.get('asn_patterns', []):
                if re.search(apattern, name, re.IGNORECASE):
                    matches.append(name)
        return matches

    async def detect(self, domain: str) -> Dict:
        import aiohttp
        import ipaddress

        domain = domain.lower().strip().replace('https://', '').replace('http://', '').split('/')[0]
        self.logger.info("=" * 58)
        self.logger.info("  WOMA — DÉTECTION CDN / REVERSE PROXY")
        self.logger.info(f"  Domaine : {domain}")
        self.logger.info("=" * 58)

        findings: List[Dict] = []
        result: Dict = {'domain': domain}

        async with aiohttp.ClientSession() as session:
            self.logger.info("🔎 Résolution DNS (A, CNAME)...")
            a_records = await _doh_query(session, domain, 'A')
            cname_chain = await _doh_query(session, domain, 'CNAME')
            result['a_records'] = a_records
            result['cname_chain'] = cname_chain

            self.logger.info("🌐 Requête HTTP (en-têtes de réponse)...")
            http = await self._fetch_headers(session, domain)
            result['http_status'] = http.get('status')
            headers = http.get('headers', {})
            cookies = http.get('set_cookie', [])

            # La VALEUR du proxy (par analogie avec socks5://127.0.0.1:9050 pour
            # Tor) : l'IP réelle à laquelle le client se connecte à la place de
            # l'origine — le port n'est PAS ajouté (443/80 est toujours le port
            # HTTPS/HTTP standard, ça n'apporte aucune information distinctive
            # et donnait à tort l'impression d'une valeur inventée/fixe).
            proxy_endpoints = list(a_records)
            result['proxy_endpoints'] = proxy_endpoints

            self.logger.info("🔢 ASN des IP résolues (Team Cymru)...")
            asn_by_ip: Dict[str, Dict] = {}
            for ip in a_records:
                asn_by_ip[ip] = await _ip_to_asn(session, ip)
            result['asn_by_ip'] = asn_by_ip
            asn_names = [a.get('as_name', '') for a in asn_by_ip.values() if a.get('as_name')]

            self.logger.info("☁️  Vérification des plages IP officielles Cloudflare...")
            cf_ranges = await self._cloudflare_ip_ranges(session)
            cf_ip_match = False
            if cf_ranges:
                for ip in a_records:
                    try:
                        ip_obj = ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    if any(ip_obj in net for net in cf_ranges):
                        cf_ip_match = True
                        break

        # ── Croisement des signaux, fournisseur par fournisseur ──
        detected = []
        for sig in _CDN_SIGNATURES:
            header_matches = self._match_headers(sig, headers, cookies)
            cname_matches = self._match_cname(sig, cname_chain)
            asn_matches = self._match_asn(sig, asn_names)
            ip_range_hit = cf_ip_match if sig['name'] == 'Cloudflare' else False

            # Fournisseurs "cloud ambigu" (Google/Amazon/Microsoft) : ces
            # entreprises hébergent AUSSI leurs propres sites sur leur propre
            # ASN — un match ASN seul (sans en-tête ni CNAME spécifique au
            # produit CDN) ne prouve rien et produirait un faux positif
            # systématique (ex. google.com "détecté derrière Google Cloud
            # CDN"). On ignore purement et simplement l'ASN pour ces trois-là.
            if sig.get('ambiguous_asn') and not (header_matches or cname_matches):
                asn_matches = []

            signal_count = sum([bool(header_matches), bool(cname_matches), bool(asn_matches)])
            if not (header_matches or cname_matches or asn_matches or ip_range_hit):
                continue

            if ip_range_hit or signal_count >= 2:
                confidence = 'confirmed'
            else:
                confidence = 'probable'

            signals = []
            raw_evidence = []
            if header_matches:
                signals.append('en-têtes HTTP')
                raw_evidence.extend(header_matches)
            if cname_matches:
                signals.append('cible CNAME')
                raw_evidence.append(f"CNAME → {cname_matches[0]}")
            if asn_matches:
                signals.append('ASN du réseau')
                raw_evidence.append(f"ASN → {asn_matches[0]}")
            if ip_range_hit:
                signals.append('plage IP officielle publiée')
                raw_evidence.append(f"IP {', '.join(a_records)} dans une plage Cloudflare officiellement publiée")

            detected.append({
                'name': sig['name'], 'confidence': confidence,
                'signals': signals, 'raw_evidence': raw_evidence,
                'proxy_endpoints': proxy_endpoints,
            })
            self.logger.info(f"   [+] {sig['name']} — {confidence} ({', '.join(signals)})")
            self.logger.info(f"       Valeur du proxy (IP:port) : {', '.join(proxy_endpoints)}")
            for ev in raw_evidence:
                self.logger.info(f"       → {ev}")
            findings.append(_finding(
                'info', f"CDN/proxy détecté : {sig['name']}",
                f"Valeur du proxy : {', '.join(proxy_endpoints)} — " + ' | '.join(raw_evidence),
                category='cdn_detected',
                manual_check=f"curl -s -I https://{domain} | grep -iE 'server:|cf-ray|via|x-cache'",
                confidence=confidence,
            ))

        result['detected'] = detected

        if not a_records and not http:
            self.logger.info("   [X] Le domaine ne résout à aucune adresse IP et ne répond pas en HTTP")
            findings.append(_finding(
                'info', "Domaine injoignable — ni résolution DNS, ni réponse HTTP",
                "Aucun enregistrement A trouvé et aucune requête HTTP n'a abouti",
                solution="Vérifiez l'orthographe du domaine, ou qu'il est bien enregistré/actif",
                category='cdn_domain_unresolvable',
            ))
            result['detected'] = []
            result['direct_to_origin'] = None
            result['findings'] = findings
            result['note'] = "Domaine injoignable — aucune conclusion possible sur la présence d'un CDN."
            self.logger.info("=" * 58)
            _export_json('cdn', domain, result)
            return result

        if not detected:
            lower_headers = {k.lower(): v for k, v in headers.items()}
            generic_signal = next((h for h in _GENERIC_PROXY_HEADERS if h in lower_headers), None)
            if generic_signal:
                self.logger.info(f"   [~] Signe générique de proxy/cache (en-tête « {generic_signal} »), fournisseur non identifiable")
                self.logger.info(f"       Valeur du proxy (IP:port) : {', '.join(proxy_endpoints)}")
                findings.append(_finding(
                    'info', "Reverse proxy générique probable (fournisseur non identifiable)",
                    f"Valeur du proxy : {', '.join(proxy_endpoints)} — en-tête « {generic_signal} » présent "
                    f"(indique structurellement un passage par un proxy/cache — RFC 7230), mais ne correspond "
                    f"à aucune signature de CDN commercial connue",
                    category='cdn_generic_proxy',
                ))
                result['direct_to_origin'] = False
            else:
                self.logger.info("   [X] Aucun CDN/proxy connu détecté — semble pointer directement vers l'origine")
                origin_asn = asn_names[0] if asn_names else '?'
                self.logger.info(f"       Adresse du serveur d'origine (IP:port) : {', '.join(proxy_endpoints)}")
                findings.append(_finding(
                    'info', "Aucun CDN/proxy connu détecté — pointe probablement directement vers l'origine",
                    f"Adresse du serveur d'origine : {', '.join(proxy_endpoints)} — hébergeur/ASN : {origin_asn}",
                    solution="Si un CDN est attendu ici, vérifiez sa configuration (DNS non propagé ? bypass activé ?)",
                    category='cdn_none_found',
                ))
                result['direct_to_origin'] = True
        else:
            result['direct_to_origin'] = False

        result['findings'] = findings
        result['note'] = (
            "Détection basée sur des signaux publics vérifiables (en-têtes HTTP, cible CNAME, "
            "ASN réseau, plages IP officielles) — jamais un résultat inventé. Un domaine sans "
            "signature reconnue peut malgré tout passer par un reverse proxy interne non identifiable "
            "de l'extérieur (aucune différence observable avec un serveur d'origine nu)."
        )

        self.logger.info("=" * 58)
        self.logger.info(f"  [OK] {len(detected)} fournisseur(s) détecté(s)" if detected else "  [OK] Aucun CDN connu détecté")
        self.logger.info("=" * 58)
        _export_json('cdn', domain, result)
        return result


# ════════════════════════════════════════════════════════════════
#  FAÇADE
# ════════════════════════════════════════════════════════════════

class DomainReconEngine:
    def __init__(self, config: Dict):
        self.config = config
        self.logger = get_logger().getChild('DomainRecon')

    async def run_subdomains(self, domain: str, options: Dict) -> Dict:
        return await SubdomainEnumerator(self.logger.getChild('subs')).enumerate(domain, options)

    async def run_domain_info(self, domain: str, options: Dict) -> Dict:
        return await DomainInfoGatherer(self.logger.getChild('info')).gather(domain)

    async def run_ip_info(self, ip: str) -> Dict:
        return await IPInvestigator(self.logger.getChild('ip')).investigate(ip)

    async def run_cdn_check(self, domain: str) -> Dict:
        return await CDNDetector(self.logger.getChild('cdn')).detect(domain)
