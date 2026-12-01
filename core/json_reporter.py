# core/json_reporter.py
"""
WOMA JSON Reporter — export machine-lisible d'un audit
=============================================================================
Génère output/reports/scan_<cible>_<horodatage>.json à partir des mêmes
résultats que core/reporter.py (HTML) et core/pdf_reporter.py (PDF) — même
déduplication (core.reporter.ReportGenerator._dedupe), même score de
confiance (core/confidence_score.py) et cartographie de conformité
(core/compliance_mapping.py) que les deux autres formats, pour que les
trois exports restent cohérents entre eux.

Format destiné à l'intégration (CI/CD, SIEM, scripts d'analyse) — pas de
mise en forme HTML/PDF, uniquement des données structurées.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict

from utils.logger import get_logger
from core.reporter import ReportGenerator
from core.confidence_score import score_finding
from core.compliance_mapping import map_finding

try:
    from core.evidence import evidence_for_finding as _evidence_for
except Exception:  # robustesse : le rapport JSON ne doit jamais échouer pour ça
    def _evidence_for(_):
        return None


class JSONReportGenerator:
    """Génère un export JSON structuré à partir des mêmes résultats que ReportGenerator."""

    def __init__(self, config: Dict):
        self.config = config
        self.logger = get_logger().getChild('JSONReportGenerator')
        output_path = config.get('output', {}).get('path', 'output/reports')
        base_dir = Path(config.get('paths', {}).get('base', '.'))
        self.reports_dir = (base_dir / output_path).resolve() if not Path(output_path).is_absolute() else Path(output_path).resolve()
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    async def generate(self, results: Dict, lang: str = 'fr') -> str:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        target = str(results.get('target', 'unknown')).replace('http://', '').replace('https://', '').replace('/', '_')
        path = self.reports_dir / f"scan_{target}_{timestamp}.json"

        vulns = results.get('vulnerabilities', [])
        summary = results.get('summary') or {}
        if not summary:
            summary = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
            for v in vulns:
                sev = str(v.get('severity', 'info')).replace('Severity.', '').lower().strip()
                summary[sev] = summary.get(sev, 0) + 1

        grouped = ReportGenerator._dedupe(vulns)
        findings = []
        for vuln, count in grouped:
            sev = str(vuln.get('severity', 'info')).replace('Severity.', '').lower().strip()
            findings.append({
                'name': vuln.get('name', ''),
                'severity': sev,
                'occurrences': count,
                'url': vuln.get('url', ''),
                'description': vuln.get('description', ''),
                'evidence': vuln.get('evidence', ''),
                'solution': vuln.get('solution', ''),
                'cvss': vuln.get('cvss'),
                'category': vuln.get('category', ''),
                'wstg_id': vuln.get('wstg_id', ''),
                'confidence': score_finding(vuln),
                'compliance': map_finding(vuln.get('category', ''), lang),
                # Preuve rejouable (commande curl) quand le finding porte une URL.
                'evidence_replay': _evidence_for(vuln),
            })

        document = {
            'woma_version': '1.0.0',
            'target': results.get('target', ''),
            'generated_at': datetime.now().isoformat(),
            'lang': lang,
            'summary': summary,
            'findings_count': len(findings),
            'findings': findings,
        }

        with open(path, 'w', encoding='utf-8') as f:
            json.dump(document, f, ensure_ascii=False, indent=2)

        self.logger.info(f"🧾 Rapport JSON généré : {path}")
        return str(path)
