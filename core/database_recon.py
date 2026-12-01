# core/database_recon.py
"""
WOMA - Reconnaissance de base de données (kra database / kra data-vuln)
Version: Production 1.0

Orchestre core/exploiter.py::SQLiExploiter (déjà utilisé par `kra exploit-sqli`,
signatures d'erreur SGBD précises et éprouvées) pour deux commandes distinctes :

  kra database <url>   — IDENTIFICATION uniquement. Type de SGBD (si une
                          signature d'erreur précise le prouve), panneaux
                          d'administration exposés (phpMyAdmin/Adminer/...),
                          ports SGBD courants joignables. Zéro extraction,
                          zéro test différentiel — une seule sonde
                          non destructive (apostrophe) par paramètre.

  kra data-vuln <url>   — RECHERCHE DE VULNÉRABILITÉ (pas d'extraction de
                          données réelles — voir kra exploit-sqli pour ça).
                          Error-based + booléen calibré + temporel confirmé
                          par répétition. Niveaux de confiance honnêtes
                          (confirmed / probable), jamais de verdict binaire
                          sur un signal isolé faible.

Contexte : ces deux commandes sont utilisées lors d'audits contractuels —
un faux positif ou (pire) un faux négatif a un coût réel de crédibilité.
Toute conclusion doit être traçable à une preuve technique précise, jamais
une déduction depuis un texte de page ou un signal unique fragile.
"""

import asyncio
from typing import Dict, List
from urllib.parse import urlparse

from core.exploiter import SQLiExploiter
from core.soft_404 import get_baseline

# Panneaux d'administration de SGBD courants — existence vérifiée via le
# même garde-fou anti-soft-404 que kra file/kra repertory (jamais un simple
# statut 200, toujours comparé à la ligne de base 404 calibrée du site).
_DB_ADMIN_PANELS = [
    '/phpmyadmin/', '/phpMyAdmin/', '/pma/', '/adminer.php', '/adminer/',
    '/pgadmin/', '/pgadmin4/', '/mongo-express/', '/rockmongo/',
    '/dbadmin/', '/mysql/', '/db/', '/sql/',
]

# Ports SGBD courants — simple sonde de joignabilité TCP (jamais de tentative
# d'authentification ni d'exécution de requête). Un port ouvert ne prouve PAS
# que le site web l'utilise réellement ; c'est une information d'exposition
# réseau, présentée séparément de la preuve applicative (signature d'erreur).
_DB_PORTS = {
    3306: 'MySQL/MariaDB', 5432: 'PostgreSQL', 1433: 'Microsoft SQL Server',
    1521: 'Oracle', 27017: 'MongoDB', 6379: 'Redis', 9200: 'Elasticsearch',
    5984: 'CouchDB', 7000: 'Cassandra', 11211: 'Memcached',
}


async def _check_admin_panels(http_client, base_url: str) -> List[Dict]:
    found = []
    baseline = await get_baseline(http_client, base_url)
    for path in _DB_ADMIN_PANELS:
        test_url = urlparse(base_url)._replace(path=path, query='').geturl()
        try:
            text, status, _ = await http_client.get(test_url)
        except Exception:
            continue
        if baseline.looks_found(status, text):
            # looks_found() traite 401/403 comme "existe" (au sens : ce n'est
            # pas un soft-404) — mais un panneau qui répond 403 est PROTÉGÉ,
            # pas exposé. Ne jamais confondre "détecté" et "accessible sans
            # authentification" : seul un vrai 2xx est une exposition réelle.
            found.append({
                'path': path, 'url': test_url, 'status': status,
                'accessible': 200 <= status < 300,
            })
    return found


async def _check_db_ports(hostname: str, timeout: float = 2.0) -> List[Dict]:
    async def probe(port, label):
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, port), timeout=timeout
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return {'port': port, 'service': label, 'reachable': True}
        except Exception:
            return None

    results = await asyncio.gather(*(probe(p, l) for p, l in _DB_PORTS.items()))
    return [r for r in results if r]


async def scan_database_info(url: str, http_client, progress_cb=None) -> Dict:
    """`kra database <url>` — identification + infos, aucune preuve de
    vulnérabilité recherchée ici (voir scan_database_vulnerabilities)."""
    parsed = urlparse(url)
    hostname = parsed.hostname or parsed.netloc.split(':')[0]

    if progress_cb:
        progress_cb(f"[DB] Sonde des paramètres GET de {url}...")
    exploiter = SQLiExploiter(http_client)
    fingerprint = await exploiter.fingerprint_dbms(url)

    if progress_cb:
        progress_cb("[DB] Recherche de panneaux d'administration exposés...")
    admin_panels = await _check_admin_panels(http_client, url)

    if progress_cb:
        progress_cb("[DB] Sonde des ports SGBD courants (joignabilité TCP)...")
    open_ports = await _check_db_ports(hostname) if hostname else []

    return {
        'url': url,
        'hostname': hostname,
        'dbms': fingerprint['dbms'],
        'confidence': fingerprint['confidence'],
        'evidence': fingerprint['evidence'],
        'parameters_tested': fingerprint['parameters_tested'],
        'per_parameter': fingerprint['per_parameter'],
        'admin_panels_exposed': admin_panels,
        'db_ports_reachable': open_ports,
        'note': fingerprint['note'],
    }


async def scan_database_vulnerabilities(url: str, http_client, progress_cb=None) -> Dict:
    """`kra data-vuln <url>` — recherche de vulnérabilité, jamais d'extraction."""
    if progress_cb:
        progress_cb(f"[DB-VULN] Test error-based sur les paramètres de {url}...")
    exploiter = SQLiExploiter(http_client)

    if progress_cb:
        progress_cb("[DB-VULN] Calibration + test booléen différentiel...")
        progress_cb("[DB-VULN] Test temporel (délai réel mesuré, confirmé par répétition)...")

    result = await exploiter.scan_vulnerabilities(url, deep=True)
    return result
