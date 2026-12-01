# core/panel_scanner.py
"""
WOMA Panel Scanner — détection de panneaux d'administration d'hébergement
===========================================================================
kra panel-scan <hôte>   Détecte cPanel/WHM/Webmail exposés + indices
                        d'hébergement Hostinger (hPanel) — SANS identifiant,
                        aucune tentative de mot de passe.

Deux réalités techniques bien différentes, traitées honnêtement (pas de
fonctionnalité feinte) :

  - cPanel / WHM / Webmail sont AUTO-HÉBERGÉS par domaine/serveur (ports
    2082/2083/2086/2087/2095/2096) — réellement détectables depuis
    l'extérieur : page de login signée, bannières, version parfois divulguée.

  - hPanel (Hostinger) est un panneau CENTRALISÉ côté Hostinger, jamais
    exposé sur le domaine du client — indétectable en tant que tel depuis
    l'extérieur. WOMA détecte à la place les INDICES d'hébergement Hostinger
    (serveurs de noms) pour orienter l'audit : si le site est chez Hostinger,
    le pentester doit vérifier MANUELLEMENT (2FA, journal d'accès...) sur le
    portail hpanel.hostinger.com, ce que WOMA ne peut pas sonder de l'extérieur.

Chaque finding fournit une commande de vérification manuelle — même
philosophie que `kra ssh-scan` : aucune tentative d'identifiant, jamais.

⚠️ Usage autorisé uniquement (serveur vous appartenant ou autorisé).
"""

import re
from typing import Dict, List, Optional, Tuple

import aiohttp

from utils.logger import get_logger

PROBE_TIMEOUT = 6

# port -> (libellé, https, sensibilité)
_CPANEL_PORTS = {
    2082: ('cPanel', False, 'medium'),
    2083: ('cPanel (SSL)', True, 'medium'),
    2086: ('WHM', False, 'high'),      # accès niveau root du serveur — plus sensible
    2087: ('WHM (SSL)', True, 'high'),
    2095: ('Webmail', False, 'low'),
    2096: ('Webmail (SSL)', True, 'low'),
}

# Signatures textuelles des pages de login (titre, footer, cookies)
_CPANEL_SIGNS = re.compile(r'cpanel|whm\b|web\s*host\s*manager|cpsession', re.IGNORECASE)
_WEBMAIL_SIGNS = re.compile(r'webmail|roundcube|horde\b', re.IGNORECASE)
_VERSION_RE = re.compile(r'cpanel[^\d]{0,20}(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)', re.IGNORECASE)

# Serveurs de noms caractéristiques d'un hébergement Hostinger (hPanel)
_HOSTINGER_NS_PATTERNS = ('hostinger', 'dns-parking.com')


def _finding(severity: str, name: str, evidence: str, solution: str = '', category: str = '',
             manual_check: Optional[str] = None) -> Dict:
    return {
        'severity': severity, 'name': name, 'evidence': evidence,
        'solution': solution, 'category': category, 'manual_check': manual_check,
    }


class PanelScanner:
    """Sonde credential-free les panneaux d'administration d'hébergement d'une cible."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('PanelScanner')

    async def _fetch(self, url: str) -> Tuple[str, int, Dict]:
        try:
            connector = aiohttp.TCPConnector(ssl=False)
            timeout = aiohttp.ClientTimeout(total=PROBE_TIMEOUT)
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                async with session.get(url, allow_redirects=True) as resp:
                    text = await resp.text(errors='replace')
                    return text, resp.status, dict(resp.headers)
        except Exception as e:
            self.logger.debug(f"GET {url}: {e}")
            return '', 0, {}

    # ── cPanel / WHM / Webmail (auto-hébergés, réellement détectables) ──

    async def _probe_cpanel_port(self, host: str, port: int, label: str, https: bool) -> Dict:
        scheme = 'https' if https else 'http'
        url = f"{scheme}://{host}:{port}/"
        text, status, headers = await self._fetch(url)
        reachable = status != 0
        looks_like_panel = bool(reachable and (_CPANEL_SIGNS.search(text) or _WEBMAIL_SIGNS.search(text)))
        version = None
        if reachable:
            m = _VERSION_RE.search(text)
            if m:
                version = m.group(1)
        return {
            'port': port, 'label': label, 'url': url, 'reachable': reachable,
            'status': status, 'looks_like_panel': looks_like_panel, 'version': version,
        }

    async def scan_cpanel(self, host: str) -> Dict:
        import asyncio
        self.logger.info(f"🔎 Recherche de cPanel/WHM/Webmail sur {host}...")
        probes = await asyncio.gather(*[
            self._probe_cpanel_port(host, port, label, https)
            for port, (label, https, _) in _CPANEL_PORTS.items()
        ])

        findings: List[Dict] = []
        exposed = [p for p in probes if p['reachable'] and p['looks_like_panel']]
        for p in exposed:
            sensitivity = _CPANEL_PORTS[p['port']][2]
            self.logger.info(f"   [+] {p['label']} détecté sur le port {p['port']}")
            findings.append(_finding(
                sensitivity if sensitivity != 'high' else 'high',
                f"{p['label']} exposé publiquement (port {p['port']})",
                f"Page de connexion {p['label']} accessible sur {p['url']}",
                solution=(
                    "Restreindre l'accès par IP/VPN (cPHulk, pare-feu, ou proxy) — "
                    "particulièrement critique pour WHM (accès root au serveur)"
                    if p['port'] in (2086, 2087) else
                    "Restreindre l'accès par IP/VPN, activer 2FA sur les comptes cPanel"
                ),
                category='panel_exposed',
                manual_check=f"curl -I '{p['url']}'   # confirmer la page de connexion",
            ))
            if p['version']:
                findings.append(_finding(
                    'medium', f"Version cPanel divulguée : {p['version']}",
                    f"Détectée sur {p['url']}",
                    solution="Mettre à jour cPanel vers la dernière version LTS/stable",
                    category='version_disclosure',
                    manual_check=f"searchsploit cpanel {p['version']}",
                ))
                # CVE en temps réel (NVD, cache 7j, repli hors-ligne restreint)
                try:
                    from core.cve_lookup import CVELookup
                    cve_result = await CVELookup(self.logger.getChild('cve')).search('cpanel', p['version'])
                    for cve in cve_result['cves']:
                        cve_severity = 'high' if (cve.get('cvss') or 0) >= 7.0 else 'medium'
                        findings.append(_finding(
                            cve_severity, f"cPanel potentiellement vulnérable ({cve['id']})",
                            f"{p['version']} — {cve['description'][:200]}"
                            + (f" (CVSS {cve['cvss']})" if cve.get('cvss') else ''),
                            solution="Mettre à jour cPanel vers la dernière version LTS/stable",
                            category='known_cve',
                            manual_check=f"searchsploit cpanel {p['version']}   # confirmer — {cve_result['note']}",
                        ))
                except Exception as e:
                    self.logger.debug(f"Recherche CVE cPanel {p['version']} échouée : {e}")

        if not exposed:
            self.logger.info("   [X] Aucun cPanel/WHM/Webmail détecté")

        return {
            'ports_probed': list(_CPANEL_PORTS.keys()),
            'ports_exposed': [p['port'] for p in exposed],
            'details': probes,
            'findings': findings,
        }

    # ── hPanel / Hostinger (centralisé, non-détectable en tant que tel) ──

    async def detect_hostinger_hosting(self, host: str) -> Dict:
        """
        Indices d'hébergement Hostinger via les serveurs de noms (NS).
        hPanel lui-même n'est jamais exposé sur le domaine du client — c'est
        un panneau centralisé sur hpanel.hostinger.com, indétectable de
        l'extérieur. On se contente de signaler la probabilité d'hébergement
        pour orienter le pentester vers une vérification manuelle côté portail.
        """
        from core.domain_recon import _doh_query
        self.logger.info(f"🔎 Recherche d'indices d'hébergement Hostinger (NS) sur {host}...")
        try:
            async with aiohttp.ClientSession() as session:
                ns_records = await _doh_query(session, host, 'NS')
        except Exception as e:
            self.logger.debug(f"NS lookup {host}: {e}")
            ns_records = []

        matched = [ns for ns in ns_records if any(p in ns.lower() for p in _HOSTINGER_NS_PATTERNS)]
        findings = []
        if matched:
            self.logger.info(f"   [+] Serveurs de noms évoquant Hostinger : {', '.join(matched)}")
            findings.append(_finding(
                'info', "Hébergement probable chez Hostinger (hPanel)",
                f"Serveurs de noms : {', '.join(matched)}",
                solution=(
                    "hPanel n'est PAS exposé sur ce domaine (panneau centralisé chez "
                    "l'hébergeur) — vérifiez MANUELLEMENT sur hpanel.hostinger.com : "
                    "authentification à deux facteurs activée, journal des connexions, "
                    "utilisateurs autorisés sur le compte d'hébergement"
                ),
                category='hostinger_hosting_hint',
                manual_check=f"dig NS {host} +short   # confirmer les serveurs de noms",
            ))
        else:
            self.logger.info("   [X] Aucun indice d'hébergement Hostinger dans les NS")

        return {'ns_records': ns_records, 'hostinger_likely': bool(matched), 'findings': findings}

    # ── point d'entrée combiné ───────────────────────────────────────

    async def scan(self, host: str) -> Dict:
        cpanel_result = await self.scan_cpanel(host)
        hostinger_result = await self.detect_hostinger_hosting(host)
        return {
            'host': host,
            'cpanel': cpanel_result,
            'hostinger': hostinger_result,
            'findings': cpanel_result['findings'] + hostinger_result['findings'],
        }
