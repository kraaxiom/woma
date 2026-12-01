# core/scan_history.py
"""
WOMA Scan History Store — instantanés JSON pour comparer deux audits
=============================================================================
Chaque `kra run` (déclenché manuellement, via `kra multi-scan`, ou via un
scan récurrent — core/scheduler.py) enregistre un instantané JSON de ses
constats dans output/history/<cible-slug>/<timestamp>.json, INDÉPENDAMMENT
du rapport HTML/PDF déjà généré (core/reporter.py / core/pdf_reporter.py).
Cela permet à `kra diff <cible>` de comparer deux audits successifs sans
reparser du HTML/PDF.

Un constat est identifié par une clé stable (nom + URL + catégorie) — les
mêmes champs que core/reporter.py::_dedupe() utilise déjà pour fusionner les
doublons au sein d'un même rapport. Deux constats partageant cette clé d'un
audit à l'autre sont considérés comme « le même problème », même si sa
sévérité affichée a changé entre-temps.
"""

import json
import re
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple

from utils.logger import get_logger


def _slug(target: str) -> str:
    s = re.sub(r'^https?://', '', str(target or ''))
    s = re.sub(r'[^a-zA-Z0-9._-]', '_', s)
    return s.strip('_') or 'target'


def _finding_key(f: Dict) -> Tuple[str, str, str]:
    return (str(f.get('name', '')).strip(), str(f.get('url', '')).strip(), str(f.get('category', '')).strip())


class ScanHistoryStore:
    """Persiste et compare les instantanés de constats d'une cible entre deux audits."""

    def __init__(self, config: Dict, logger=None):
        self.logger = logger or get_logger().getChild('ScanHistoryStore')
        base_dir = Path(config.get('paths', {}).get('base', '.'))
        output_path = config.get('output', {}).get('path', 'output/reports')
        reports_dir = Path(output_path) if Path(output_path).is_absolute() else (base_dir / output_path)
        # output/history est un dossier frère de output/reports
        self.history_dir = reports_dir.parent / 'history'
        self.history_dir.mkdir(parents=True, exist_ok=True)

    def _target_dir(self, target: str) -> Path:
        d = self.history_dir / _slug(target)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save_snapshot(self, target: str, results: Dict) -> str:
        """Enregistre un instantané des constats d'un audit ; renvoie le chemin du fichier JSON."""
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        path = self._target_dir(target) / f"{ts}.json"
        vulns = results.get('vulnerabilities', [])
        snapshot = {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'summary': results.get('summary', {}),
            'findings': [
                {
                    'name': f.get('name', ''), 'url': f.get('url', ''), 'category': f.get('category', ''),
                    'severity': str(f.get('severity', 'info')).replace('Severity.', '').lower(),
                }
                for f in vulns
            ],
        }
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(snapshot, fh, ensure_ascii=False, indent=2)
        return str(path)

    def list_snapshots(self, target: str) -> List[Path]:
        return sorted(self._target_dir(target).glob('*.json'))

    def diff_latest(self, target: str) -> Dict:
        """Compare les DEUX derniers instantanés d'une cible. Honnête si < 2 disponibles."""
        snaps = self.list_snapshots(target)
        if len(snaps) < 2:
            return {
                'target': target, 'available': False, 'snapshots_count': len(snaps),
                'reason': (
                    "Un seul audit enregistré pour cette cible — au moins 2 sont nécessaires pour comparer."
                    if len(snaps) == 1 else
                    "Aucun audit enregistré pour cette cible (lancez d'abord `kra run <cible>`)."
                ),
            }

        with open(snaps[-1], encoding='utf-8') as f:
            latest = json.load(f)
        with open(snaps[-2], encoding='utf-8') as f:
            previous = json.load(f)

        prev_map = {_finding_key(f): f for f in previous['findings']}
        latest_map = {_finding_key(f): f for f in latest['findings']}

        new_findings = [f for k, f in latest_map.items() if k not in prev_map]
        fixed_findings = [f for k, f in prev_map.items() if k not in latest_map]
        unchanged_count = sum(1 for k in latest_map if k in prev_map)

        return {
            'target': target, 'available': True, 'snapshots_count': len(snaps),
            'previous_timestamp': previous['timestamp'], 'latest_timestamp': latest['timestamp'],
            'new_findings': new_findings, 'fixed_findings': fixed_findings,
            'unchanged_count': unchanged_count,
        }
