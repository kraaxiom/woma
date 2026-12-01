# core/compliance_mapping.py
"""
WOMA Compliance Mapping — cartographie THÉMATIQUE bilingue (FR/EN) des
constats vers des référentiels de conformité
=============================================================================
Associe la `category` d'un finding (déjà présente sur les résultats de
kra ssh-scan/panel-scan/service-scan/momo-scan et des modules WSTG) à des
référentiels de conformité reconnus — pour aider un client à situer un
constat technique dans son obligation réglementaire.

⚠️ HONNÊTETÉ DÉLIBÉRÉE : ceci mappe vers des THÈMES de contrôle (ISO 27001
Annexe A, PCI-DSS), dont les intitulés sont stables et documentés
publiquement — pas vers des numéros d'article precis d'instructions
BCEAO/UEMOA. Ces textes réglementaires évoluent et varient selon le secteur
(établissement de crédit, émetteur de monnaie électronique...) ; inventer
une référence d'article précise serait la pire chose qu'un outil de
conformité puisse faire (un client pourrait s'appuyer dessus dans une
réponse d'audit officielle). WOMA signale donc la PERTINENCE réglementaire
en zone UEMOA de façon générique, et renvoie vers le responsable conformité
pour la citation exacte applicable.
"""

from typing import Dict, List, Optional

# theme_key -> libellés bilingues des contrôles ISO 27001 Annexe A / PCI-DSS v4.0
_THEMES: Dict[str, Dict[str, Dict[str, str]]] = {
    'auth': {
        'iso27001': {'fr': "A.8.5 — Authentification sécurisée", 'en': "A.8.5 — Secure authentication"},
        'pci_dss': {'fr': "8.3 — Authentification forte", 'en': "8.3 — Strong authentication"},
    },
    'unique_id': {
        'iso27001': {'fr': "A.8.5 — Authentification sécurisée", 'en': "A.8.5 — Secure authentication"},
        'pci_dss': {'fr': "8.2 — Identification unique", 'en': "8.2 — Unique identification"},
    },
    'privileged_access': {
        'iso27001': {'fr': "A.8.2 — Droits d'accès privilégiés", 'en': "A.8.2 — Privileged access rights"},
        'pci_dss': {'fr': "7.2 — Restriction des accès", 'en': "7.2 — Access restriction"},
    },
    'crypto': {
        'iso27001': {'fr': "A.8.24 — Cryptographie", 'en': "A.8.24 — Use of cryptography"},
        'pci_dss': {'fr': "4.2 — Chiffrement des transmissions", 'en': "4.2 — Encryption of transmissions"},
    },
    'network': {
        'iso27001': {'fr': "A.8.20 — Sécurité des réseaux", 'en': "A.8.20 — Network security"},
        'pci_dss': {'fr': "1.3 — Restriction des flux réseau", 'en': "1.3 — Network flow restriction"},
    },
    'hardening': {
        'iso27001': {'fr': "A.8.9 — Gestion des configurations", 'en': "A.8.9 — Configuration management"},
        'pci_dss': {'fr': "2.2 — Durcissement des configurations", 'en': "2.2 — Configuration hardening"},
    },
    'data_leak': {
        'iso27001': {'fr': "A.8.12 — Prévention de la fuite de données", 'en': "A.8.12 — Data leakage prevention"},
        'pci_dss': {'fr': "3.2 — Protection des données stockées", 'en': "3.2 — Protection of stored data"},
    },
    'vuln_mgmt': {
        'iso27001': {'fr': "A.8.8 — Gestion des vulnérabilités techniques", 'en': "A.8.8 — Management of technical vulnerabilities"},
        'pci_dss': {'fr': "6.3 — Correctifs de sécurité", 'en': "6.3 — Security patches"},
    },
    'secure_coding': {
        'iso27001': {'fr': "A.8.28 — Codage sécurisé", 'en': "A.8.28 — Secure coding"},
        'pci_dss': {'fr': "6.2 — Développement sécurisé", 'en': "6.2 — Secure development"},
    },
    'app_security': {
        'iso27001': {'fr': "A.8.26 — Exigences de sécurité applicative", 'en': "A.8.26 — Application security requirements"},
        'pci_dss': {'fr': "6.2 — Développement sécurisé", 'en': "6.2 — Secure development"},
    },
    'vendor': {
        'iso27001': {'fr': "A.5.19 — Sécurité dans les relations fournisseurs", 'en': "A.5.19 — Information security in supplier relationships"},
        'pci_dss': None,
    },
}

# category (voir les modules *_scanner.py/ssh_client.py/exploiter.py) -> theme_key
_CATEGORY_THEME: Dict[str, str] = {
    # Authentification / contrôle d'accès
    'password_auth_enabled': 'auth',
    'kbdint_auth_enabled': 'auth',
    'no_auth_required': 'unique_id',
    'sudo_nopasswd': 'privileged_access',
    'trust_auth': 'auth',
    'suid': 'privileged_access',
    'sgid': 'privileged_access',
    'world_writable': 'hardening',
    # Chiffrement / algorithmes
    'weak_cipher': 'crypto',
    'weak_mac': 'crypto',
    'legacy_mac': 'crypto',
    'legacy_host_key_algo': 'crypto',
    'xst': 'crypto',
    # Exposition réseau / durcissement
    'panel_exposed': 'network',
    'service_exposed': 'network',
    'dangerous_method': 'hardening',
    'directory_listing': 'hardening',
    'backup_exposed': 'data_leak',
    'source_disclosure': 'data_leak',
    'dotfile_exposed': 'data_leak',
    # Vulnérabilités logicielles / mises à jour
    'known_cve': 'vuln_mgmt',
    'outdated_version': 'vuln_mgmt',
    'version_disclosure': 'vuln_mgmt',
    'banner_disclosure': 'hardening',
    # Injections / code applicatif
    'xss': 'secure_coding',
    'sqli': 'secure_coding',
    'lfi': 'secure_coding',
    'error_disclosure': 'secure_coding',
    'missing_headers': 'secure_coding',
    'info_disclosure': 'data_leak',
    # Mobile money / paiement
    'momo_endpoint_discovered': 'app_security',
    'momo_data_leak': 'data_leak',
    'hostinger_hosting_hint': 'vendor',
}

_UEMOA_NOTE = {
    'fr': (
        "Pertinent pour la cyber-résilience des acteurs financiers en zone UEMOA (établissements de "
        "crédit, émetteurs de monnaie électronique) — consultez votre responsable conformité pour "
        "l'instruction BCEAO exacte applicable à votre secteur ; WOMA ne cite pas d'article précis "
        "(les textes varient et évoluent, une citation erronée serait pire qu'aucune)."
    ),
    'en': (
        "Relevant to the cyber-resilience of financial actors in the UEMOA zone (credit institutions, "
        "e-money issuers) — check with your compliance officer for the exact BCEAO instruction "
        "applicable to your sector; WOMA does not cite a specific article number "
        "(these texts change and vary by sector, and a wrong citation would be worse than none)."
    ),
}


def map_finding(category: str, lang: str = 'fr') -> Optional[Dict[str, str]]:
    """Renvoie {'iso27001': ..., 'pci_dss': ..., 'uemoa_note': ...} (localisé) ou None si non cartographié."""
    lang = lang if lang in ('fr', 'en') else 'fr'
    theme_key = _CATEGORY_THEME.get(category)
    theme = _THEMES.get(theme_key) if theme_key else None
    if not theme:
        return None
    result = {}
    if theme.get('iso27001'):
        result['iso27001'] = theme['iso27001'][lang]
    if theme.get('pci_dss'):
        result['pci_dss'] = theme['pci_dss'][lang]
    result['uemoa_note'] = _UEMOA_NOTE[lang]
    return result


def map_findings(findings: List[Dict], lang: str = 'fr') -> List[Dict]:
    """Enrichit une liste de findings avec `compliance` (localisé) quand une correspondance existe."""
    for f in findings:
        mapping = map_finding(f.get('category', ''), lang)
        if mapping:
            f['compliance'] = mapping
    return findings
