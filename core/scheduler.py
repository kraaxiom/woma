# core/scheduler.py
"""
WOMA Recurring Scan Scheduler — scans automatiques à intervalle régulier
=============================================================================
kra schedule <cible> <minutes>   Programme un `kra run` automatique toutes
                                 les N minutes tant que le serveur WOMA tourne.
kra schedule-list                Liste les programmations actives.
kra schedule-remove <cible>      Retire une programmation.

⚠️ LIMITE HONNÊTE, à ne jamais maquiller : ceci n'est PAS un vrai cron
système. Les programmations ne survivent PAS à un redémarrage de la machine
ni à un arrêt du process WOMA — contrairement à cron (Linux) ou au
Planificateur de tâches (Windows). Tant que `python app.py` tourne, un
thread dédié (app.py::_scheduler_loop) vérifie les échéances toutes les 60
secondes et déclenche `kra run` automatiquement. Pour une vraie persistance
au reboot, combiner avec le Planificateur de tâches Windows / cron Linux
qui appelle directement l'API `/api/scan/run` (voir aussi `kra multi-scan`
pour l'équivalent scriptable en une seule exécution).

Chaque exécution programmée enregistre un instantané (core/scan_history.py)
comparable au précédent via `kra diff <cible>`.
"""

import json
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from utils.logger import get_logger

# Garde-fou anti-rafale accidentelle (ex. faute de frappe "5" au lieu de "50")
MIN_INTERVAL_MINUTES = 5


class RecurringScanScheduler:
    """Gère la liste des cibles programmées pour un `kra run` récurrent."""

    def __init__(self, config: Dict, logger=None):
        self.logger = logger or get_logger().getChild('RecurringScanScheduler')
        base_dir = Path(config.get('paths', {}).get('base', '.'))
        config_dir = Path(config.get('paths', {}).get('config', str(base_dir / 'config')))
        config_dir.mkdir(parents=True, exist_ok=True)
        self.schedules_path = config_dir / 'schedules.json'
        self._schedules: List[Dict] = self._load()

    def _load(self) -> List[Dict]:
        if self.schedules_path.exists():
            try:
                return json.loads(self.schedules_path.read_text(encoding='utf-8'))
            except Exception as e:
                self.logger.warning(f"schedules.json illisible ({e}) — on repart d'une liste vide")
        return []

    def _save(self):
        self.schedules_path.write_text(json.dumps(self._schedules, ensure_ascii=False, indent=2), encoding='utf-8')

    def add(self, target: str, interval_minutes: int, lang: str = 'fr') -> Dict:
        interval_minutes = max(int(interval_minutes), MIN_INTERVAL_MINUTES)
        now = datetime.now()
        entry = next((s for s in self._schedules if s['target'] == target), None)
        if entry:
            entry['interval_minutes'] = interval_minutes
            entry['lang'] = lang
            entry['next_run'] = (now + timedelta(minutes=interval_minutes)).isoformat()
        else:
            entry = {
                'target': target, 'interval_minutes': interval_minutes, 'lang': lang,
                'created_at': now.isoformat(),
                'next_run': (now + timedelta(minutes=interval_minutes)).isoformat(),
                'last_run': None, 'runs_count': 0,
            }
            self._schedules.append(entry)
        self._save()
        return entry

    def remove(self, target: str) -> bool:
        before = len(self._schedules)
        self._schedules = [s for s in self._schedules if s['target'] != target]
        self._save()
        return len(self._schedules) < before

    def list(self) -> List[Dict]:
        return list(self._schedules)

    def due_schedules(self) -> List[Dict]:
        now = datetime.now()
        due = []
        for s in self._schedules:
            try:
                if datetime.fromisoformat(s['next_run']) <= now:
                    due.append(s)
            except (KeyError, ValueError):
                continue
        return due

    def mark_run(self, target: str):
        now = datetime.now()
        for s in self._schedules:
            if s['target'] == target:
                s['last_run'] = now.isoformat()
                s['runs_count'] = s.get('runs_count', 0) + 1
                s['next_run'] = (now + timedelta(minutes=s['interval_minutes'])).isoformat()
        self._save()
