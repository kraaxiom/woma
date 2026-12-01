# core/surface_monitor.py
"""
WOMA — Surveillance continue de la surface d'attaque (phase 4, étape 3).

Enregistre des instantanés de la surface d'une cible (sous-domaines, ports/
services ouverts, certificats et leur expiration) et compare les deux derniers
pour émettre des **alertes** :
- nouveau sous-domaine apparu / sous-domaine disparu ;
- nouveau port ou service ouvert / port fermé ;
- certificat proche de l'expiration (seuil configurable).

Les instantanés sont stockés sous output/surface/<cible>/<horodatage>.json, en
cohérence avec core/scan_history.py. Aucun trafic réseau ici : ce module compare
des données déjà collectées (par les commandes de recon de WOMA ou fournies).
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from utils.logger import get_logger


def _slug(target: str) -> str:
    s = re.sub(r'^https?://', '', target or '').strip('/')
    return re.sub(r'[^A-Za-z0-9._-]', '_', s) or 'cible'


class SurfaceMonitor:
    def __init__(self, config: Dict, logger=None):
        self.logger = logger or get_logger().getChild('SurfaceMonitor')
        base_dir = Path(config.get('paths', {}).get('base', '.'))
        output_path = config.get('output', {}).get('path', 'output/reports')
        reports_dir = Path(output_path) if Path(output_path).is_absolute() else (base_dir / output_path)
        self.surface_dir = reports_dir.parent / 'surface'
        self.surface_dir.mkdir(parents=True, exist_ok=True)
        # Seuil d'alerte d'expiration de certificat (jours)
        self.cert_warn_days = int(config.get('monitor', {}).get('cert_warn_days', 30))

    def _target_dir(self, target: str) -> Path:
        d = self.surface_dir / _slug(target)
        d.mkdir(parents=True, exist_ok=True)
        return d

    @staticmethod
    def _normalize(surface: Dict) -> Dict:
        """Normalise une surface fournie en structure stable et triée."""
        subs = sorted({str(s).strip().lower() for s in (surface.get('subdomains') or []) if s})
        ports = sorted({f"{str(p.get('host','')).lower()}:{p.get('port')}"
                        + (f"/{p.get('service')}" if p.get('service') else '')
                        for p in (surface.get('ports') or []) if p.get('port')})
        certs = []
        for c in (surface.get('certificates') or []):
            if c.get('host'):
                certs.append({'host': str(c['host']).lower(),
                              'days_to_expiry': c.get('days_to_expiry')})
        return {'subdomains': subs, 'ports': ports, 'certificates': certs}

    def snapshot(self, target: str, surface: Dict) -> str:
        """Enregistre un instantané de surface ; renvoie le chemin du fichier."""
        # Microsecondes incluses : deux instantanés rapprochés ne se recouvrent pas.
        ts = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
        path = self._target_dir(target) / f"{ts}.json"
        data = {'target': target, 'timestamp': datetime.now().isoformat(),
                'surface': self._normalize(surface)}
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        return str(path)

    def list_snapshots(self, target: str) -> List[Path]:
        return sorted(self._target_dir(target).glob('*.json'))

    def diff_latest(self, target: str) -> Dict:
        """Compare les deux derniers instantanés et renvoie les alertes.
        Honnête si moins de 2 instantanés disponibles."""
        snaps = self.list_snapshots(target)
        # Alertes d'expiration : calculables dès 1 instantané
        alerts: List[Dict] = []

        if snaps:
            with open(snaps[-1], encoding='utf-8') as f:
                latest = json.load(f)
            for c in latest['surface'].get('certificates', []):
                d = c.get('days_to_expiry')
                if isinstance(d, (int, float)) and d <= self.cert_warn_days:
                    sev = 'high' if d <= 7 else 'medium'
                    alerts.append({
                        'type': 'cert_expiring', 'severity': sev, 'host': c['host'],
                        'message': f"Certificat de {c['host']} expire dans {int(d)} jour(s).",
                    })

        if len(snaps) < 2:
            return {
                'target': target, 'available': len(snaps) >= 1, 'snapshots_count': len(snaps),
                'alerts': alerts,
                'reason': ("Un seul instantané : comparaison de surface impossible "
                           "(alertes d'expiration tout de même calculées)." if len(snaps) == 1
                           else "Aucun instantané de surface pour cette cible."),
            }

        with open(snaps[-1], encoding='utf-8') as f:
            latest = json.load(f)
        with open(snaps[-2], encoding='utf-8') as f:
            previous = json.load(f)

        prev_s = set(previous['surface'].get('subdomains', []))
        new_s = set(latest['surface'].get('subdomains', []))
        prev_p = set(previous['surface'].get('ports', []))
        new_p = set(latest['surface'].get('ports', []))

        for sub in sorted(new_s - prev_s):
            alerts.append({'type': 'new_subdomain', 'severity': 'medium', 'host': sub,
                           'message': f"Nouveau sous-domaine apparu : {sub}."})
        for sub in sorted(prev_s - new_s):
            alerts.append({'type': 'removed_subdomain', 'severity': 'low', 'host': sub,
                           'message': f"Sous-domaine disparu : {sub}."})
        for p in sorted(new_p - prev_p):
            alerts.append({'type': 'new_port', 'severity': 'medium', 'host': p,
                           'message': f"Nouveau port/service ouvert : {p}."})
        for p in sorted(prev_p - new_p):
            alerts.append({'type': 'closed_port', 'severity': 'info', 'host': p,
                           'message': f"Port/service fermé : {p}."})

        return {
            'target': target, 'available': True, 'snapshots_count': len(snaps),
            'previous_timestamp': previous['timestamp'], 'latest_timestamp': latest['timestamp'],
            'alerts': alerts,
            'counts': {'subdomains': len(new_s), 'ports': len(new_p)},
        }
