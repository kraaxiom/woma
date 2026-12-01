# core/multi_target.py
"""
WOMA Multi-Target Scanner — file d'attente CSV de domaines
=============================================================================
kra multi-scan <chemin/vers/cibles.csv>   Lance un scan complet (`kra run`,
                                          107 modules OWASP) sur chaque cible
                                          listée dans un fichier CSV local,
                                          SÉQUENTIELLEMENT (une cible à la
                                          fois — un audit complet est déjà
                                          coûteux en requêtes ; paralléliser
                                          plusieurs cibles n'apporterait
                                          qu'un risque de rate-limit/bannissement
                                          pour un gain de temps marginal).

Format attendu : une cible par ligne (1ère colonne d'un CSV, ou une simple
liste de domaines/URLs) — les lignes vides et celles commençant par « # »
sont ignorées. Le fichier est lu depuis le DISQUE LOCAL de l'opérateur
(même modèle de confiance que `kra repertory --local` : WOMA est un outil
qui tourne sur la machine de l'opérateur, pas un service multi-utilisateurs).

Chaque cible produit son propre rapport HTML+PDF (via l'orchestrateur
existant, `kra run` normal) ; ce module ajoute un résumé agrégé (cibles
réussies/échouées, liens vers chaque rapport) — jamais de fabrication de
résultat si un scan échoue, l'échec est signalé tel quel avec son message
d'erreur réel.
"""

import csv
import re
from pathlib import Path
from typing import Dict, List, Optional

from utils.logger import get_logger

_URL_SCHEME_RE = re.compile(r'^[a-z][a-z0-9+.\-]*://', re.IGNORECASE)

# Cap défensif : un fichier CSV mal formé (ex. export accidentel d'une table
# entière) ne doit pas déclencher des centaines de scans complets par erreur.
MAX_TARGETS = 100


def _normalize_target(raw: str) -> Optional[str]:
    raw = (raw or '').strip().strip(',;')
    if not raw or raw.startswith('#'):
        return None
    if not _URL_SCHEME_RE.match(raw):
        raw = 'https://' + raw
    return raw


class MultiTargetScanner:
    """`kra multi-scan` — exécute `kra run` séquentiellement sur une liste de cibles issue d'un CSV local."""

    def __init__(self, orchestrator, logger=None):
        self.orchestrator = orchestrator
        self.logger = logger or get_logger().getChild('MultiTargetScanner')

    def load_targets(self, csv_path: str) -> List[str]:
        path = Path(csv_path).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"Fichier CSV introuvable : {csv_path}")

        targets: List[str] = []
        seen = set()
        with open(path, newline='', encoding='utf-8-sig') as f:
            reader = csv.reader(f)
            for row in reader:
                if not row:
                    continue
                candidate = _normalize_target(row[0])
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    targets.append(candidate)
                if len(targets) >= MAX_TARGETS:
                    self.logger.warning(f"Plafond de {MAX_TARGETS} cibles atteint — lignes suivantes ignorées")
                    break
        return targets

    async def scan_all(self, csv_path: str, lang: str = 'fr') -> Dict:
        targets = self.load_targets(csv_path)
        if not targets:
            return {
                'csv_path': str(csv_path), 'targets': [], 'results': [],
                'total': 0, 'succeeded': 0, 'failed': 0,
                'error': "Aucune cible valide trouvée dans le CSV",
            }

        self.logger.info(f"📋 File d'attente : {len(targets)} cible(s) — exécution séquentielle")
        results: List[Dict] = []
        for i, target in enumerate(targets, 1):
            self.logger.info(f"[{i}/{len(targets)}] Scan complet de {target}...")
            try:
                res = await self.orchestrator.execute(f'run --lang={lang}', target)
                results.append({
                    'target': target,
                    'status': res.get('status', 'unknown'),
                    'summary': res.get('summary', {}),
                    'report_path': res.get('report_path'),
                    'pdf_report_path': res.get('pdf_report_path'),
                })
                self.logger.info(f"   [OK] {target} — {sum(res.get('summary', {}).values())} constat(s)")
            except Exception as e:
                self.logger.error(f"   [ÉCHEC] {target} : {e}")
                results.append({'target': target, 'status': 'error', 'error': str(e)})

        succeeded = sum(1 for r in results if r.get('status') == 'success')
        return {
            'csv_path': str(csv_path),
            'targets': targets,
            'results': results,
            'total': len(targets),
            'succeeded': succeeded,
            'failed': len(targets) - succeeded,
        }
