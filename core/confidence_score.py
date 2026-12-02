# core/confidence_score.py
"""
WOMA Confidence Score — niveau de confiance méthodologique par constat
=============================================================================
Attribue à chaque constat un niveau de confiance qui décrit COMMENT il a été
obtenu, pas une probabilité statistique inventée. Trois niveaux, du plus au
moins fort :

  - confirmed  : preuve directe observée (contenu réel lu, poignée de main
                 protocolaire réelle, différence nette contre une empreinte
                 de référence anti-faux-positif — voir _baseline()/_exists()
                 dans ssh_client.py/momo_scanner.py/cms_fingerprint.py).
  - probable   : signal fort mais indirect (ex. correspondance de VERSION
                 avec une CVE publique — la version fuite réellement, mais
                 WOMA n'a pas vérifié que le correctif spécifique est absent
                 ni que le chemin de code vulnérable est atteignable).
  - heuristic  : absence de preuve positive (ex. « aucun endpoint trouvé »,
                 constat informatif de repli) — fourni pour la traçabilité,
                 pas une vulnérabilité en soi.
  - unrated    : les 107 modules WSTG historiques (core/engine.py) ne posent
                 pas encore ce diagnostic — WOMA l'affiche honnêtement comme
                 « non évalué » plutôt que d'inventer un niveau.

Basé sur la `category` déjà posée par chaque scanner credential-free
(core/ssh_client.py, panel_scanner.py, service_scanner.py, momo_scanner.py,
cms_fingerprint.py) — même pattern que core/compliance_mapping.py.
"""

from typing import Dict, List, Optional

_CONFIRMED = {
    # Protocole/contenu réellement observé et interprété avec certitude
    'password_auth_enabled', 'kbdint_auth_enabled', 'no_auth_required', 'trust_auth',
    'weak_cipher', 'weak_mac', 'legacy_mac', 'legacy_host_key_algo', 'xst',
    'panel_exposed', 'service_exposed', 'dangerous_method', 'directory_listing',
    'backup_exposed', 'source_disclosure', 'banner_disclosure',
    'xss', 'sqli', 'lfi', 'error_disclosure', 'missing_headers',
    'momo_data_leak', 'cms_detected', 'version_disclosure',
    'sudo_nopasswd', 'suid', 'sgid', 'world_writable',
    'accessible', 'protected', 'dotfile_exposed',
    'ip_abuse_contact', 'ip_blocklisted', 'ip_tor_exit',
    # --- Audit avancé : preuve directe observée en ligne ou hors ligne ---
    'idor',                    # accès réel à l'objet d'autrui vérifié (avec/sans session)
    'api_missing_auth',        # 2xx réel sans session, hors marqueur d'échec d'auth
    'graphql_introspection',   # introspection __schema réellement renvoyée
    'jwt_alg_none',            # en-tête alg=none lu directement
    'jwt_weak_secret',         # signature re-validée hors ligne avec un secret trivial
    'jwt_alg_confusion',       # signature HS valide avec la clé publique
    'exposed_source_map',      # fichier .map réellement servi (sources/mappings)
    'exposed_secret',          # secret à préfixe connu réellement présent
    'subdomain_takeover',      # empreinte « non réclamé » réellement renvoyée
    'cors_misconfig',          # en-tête CORS réellement observé
    'cloud_exposure',          # listing de bucket réellement renvoyé
    'prototype_pollution',     # marqueur réapparu dans une réponse propre
    'cache_poisoning',         # canary non clé réellement reflété
    'excessive_data_exposure', # champs sensibles réellement lus dans la réponse
    'mass_assignment',         # champ de test anodin réellement accepté/persisté
}

_PROBABLE = {
    # Signal fort mais indirect (version -> CVE, existence via empreinte de référence)
    'known_cve', 'outdated_version', 'momo_endpoint_discovered', 'hostinger_hosting_hint',
    'info_disclosure',
    # --- Audit avancé : signal fort mais indirect ---
    'outdated_js_library',      # version front -> CVE publique (correctif non vérifié)
    'graphql_sensitive_fields', # nom de champ sensible (accès réel non prouvé)
    'graphql_no_depth_limit',   # une requête passe (pas de preuve de DoS réel)
    'jwt_no_expiration',        # exp absent (impact selon usage réel du jeton)
    'exposed_secret_generic',   # forte entropie (vrai secret non confirmé)
    'sensitive_comment', 'internal_endpoint',
    'broken_access_control', 'api_bola_candidate',
    'insecure_deserialization', # surface détectée (signature), non exploitée
}

_HEURISTIC = {
    # Constats de repli "rien trouvé" — traçabilité, pas une preuve de vulnérabilité
    'momo_none_found', 'cms_none_found', 'auth_methods_unknown', 'skipped', 'dotfile_none_found',
    'cdn_generic_proxy', 'cdn_none_found', 'cdn_domain_unresolvable',
    'jwt_expired',              # contexte (jeton expiré), pas une faille en soi
    'mass_assignment_candidate',  # méthodes d'écriture ouvertes (à confirmer)
}

_LABELS = {
    'confirmed': {'fr': 'Confirmé', 'en': 'Confirmed'},
    'probable': {'fr': 'Probable', 'en': 'Probable'},
    'heuristic': {'fr': 'Heuristique', 'en': 'Heuristic'},
    'unrated': {'fr': 'Non évalué', 'en': 'Not assessed'},
}

_DESCRIPTIONS = {
    'confirmed': {
        'fr': "Preuve directe observée (contenu réel lu, réponse protocolaire réelle, ou nette différence contre une empreinte de référence anti-faux-positif).",
        'en': "Direct evidence observed (real content read, real protocol response, or a clear difference against an anti-false-positive baseline).",
    },
    'probable': {
        'fr': "Signal fort mais indirect (ex. version logicielle réellement divulguée, mais correspondance avec une CVE publique sans vérifier que le correctif est absent).",
        'en': "Strong but indirect signal (e.g. a software version genuinely disclosed, matched against a public CVE without verifying the patch is actually missing).",
    },
    'heuristic': {
        'fr': "Constat de repli en l'absence de preuve positive — fourni pour la traçabilité, pas une vulnérabilité en soi.",
        'en': "Fallback finding in the absence of positive evidence — provided for traceability, not a vulnerability in itself.",
    },
    'unrated': {
        'fr': "Ce module ne pose pas encore de diagnostic de confiance — vérifier manuellement.",
        'en': "This module does not yet assess confidence — verify manually.",
    },
}


def score_finding(finding: Dict) -> str:
    """Retourne 'confirmed' / 'probable' / 'heuristic' / 'unrated' pour un finding."""
    if finding.get('confidence') in ('confirmed', 'probable', 'heuristic', 'unrated'):
        return finding['confidence']
    category = finding.get('category')
    if not category:
        return 'unrated'
    if category in _CONFIRMED:
        return 'confirmed'
    if category in _PROBABLE:
        return 'probable'
    if category in _HEURISTIC:
        return 'heuristic'
    return 'unrated'


def confidence_label(level: str, lang: str = 'fr') -> str:
    lang = lang if lang in ('fr', 'en') else 'fr'
    return _LABELS.get(level, _LABELS['unrated'])[lang]


def confidence_description(level: str, lang: str = 'fr') -> str:
    lang = lang if lang in ('fr', 'en') else 'fr'
    return _DESCRIPTIONS.get(level, _DESCRIPTIONS['unrated'])[lang]


def annotate_findings(findings: List[Dict]) -> List[Dict]:
    """Ajoute `confidence` (calculé) à chaque finding qui n'en a pas déjà un."""
    for f in findings:
        f.setdefault('confidence', score_finding(f))
    return findings
