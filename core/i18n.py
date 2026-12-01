# core/i18n.py
"""
WOMA i18n — traduction FR/EN de la STRUCTURE des rapports
============================================================
Traduit les libellés/en-têtes/titres des rapports (HTML + PDF) — pas le
contenu dynamique de chaque finding (noms/preuves/solutions rédigés en
français dans les scanners). Traduire fidèlement les ~150+ chaînes de
findings dispersées dans 6 modules est un chantier à part entière ; mieux
vaut un rapport dont la STRUCTURE est proprement bilingue plutôt qu'une
traduction partielle qui mélangerait les langues de façon incohérente.

Utilisation :
    from core.i18n import t
    t('executive_summary', lang='en')   -> "Executive Summary"
    t('executive_summary', lang='fr')   -> "Résumé exécutif"   (défaut)
"""

from typing import Dict

_STRINGS: Dict[str, Dict[str, str]] = {
    'report_title':          {'fr': "Rapport d'audit de sécurité", 'en': "Security Audit Report"},
    'target':                {'fr': "Cible", 'en': "Target"},
    'generated_on':          {'fr': "Généré le", 'en': "Generated on"},
    'generated_by':          {'fr': "par WOMA v1.0.0", 'en': "by WOMA v1.0.0"},
    'executive_summary':     {'fr': "Résumé exécutif", 'en': "Executive Summary"},
    'total_findings':        {'fr': "constat(s) au total sur la cible auditée.", 'en': "finding(s) in total on the audited target."},
    'severity':              {'fr': "Sévérité", 'en': "Severity"},
    'count':                 {'fr': "Nombre", 'en': "Count"},
    'critical':              {'fr': "CRITIQUE", 'en': "CRITICAL"},
    'high':                  {'fr': "ÉLEVÉE", 'en': "HIGH"},
    'medium':                {'fr': "MOYENNE", 'en': "MEDIUM"},
    'low':                   {'fr': "FAIBLE", 'en': "LOW"},
    'info':                  {'fr': "INFO", 'en': "INFO"},
    'findings_detail':       {'fr': "Détail des constats", 'en': "Findings Detail"},
    'no_findings':           {'fr': "Aucun constat à signaler.", 'en': "No findings to report."},
    'description':           {'fr': "Description", 'en': "Description"},
    'url_target':            {'fr': "URL/Cible", 'en': "URL/Target"},
    'evidence':               {'fr': "Preuve", 'en': "Evidence"},
    'solution':               {'fr': "Solution", 'en': "Solution"},
    'cvss':                   {'fr': "CVSS", 'en': "CVSS"},
    'wstg_reference':         {'fr': "Référence WSTG", 'en': "WSTG Reference"},
    'manual_check':           {'fr': "Vérification manuelle", 'en': "Manual Verification"},
    'compliance_mapping':     {'fr': "Cartographie de conformité (thématique)", 'en': "Compliance Mapping (thematic)"},
    'footer_signed':          {'fr': "Rapport signé cryptographiquement (Ed25519)", 'en': "Cryptographically signed report (Ed25519)"},
    'page':                   {'fr': "Page", 'en': "Page"},
    'summary_table_title':    {'fr': "Résumé", 'en': "Summary"},
    'total_vulns':            {'fr': "Nombre total de vulnérabilités", 'en': "Total number of vulnerabilities"},
    'report_date':            {'fr': "Date", 'en': "Date"},
    'confidence':             {'fr': "Confiance", 'en': "Confidence"},
    'confidence_legend_title': {'fr': "Niveaux de confiance", 'en': "Confidence levels"},
}

DEFAULT_LANG = 'fr'


def t(key: str, lang: str = DEFAULT_LANG) -> str:
    """Traduit `key` vers `lang` ('fr'/'en'). Repli sur le français, puis sur la clé elle-même."""
    entry = _STRINGS.get(key)
    if not entry:
        return key
    return entry.get(lang) or entry.get(DEFAULT_LANG) or key


def normalize_lang(lang: str) -> str:
    lang = (lang or DEFAULT_LANG).lower()[:2]
    return lang if lang in ('fr', 'en') else DEFAULT_LANG
