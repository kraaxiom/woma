# core/exchange_log.py
"""
WOMA — Journal des échanges entre « les deux serveurs ».

Enregistre, pour chaque commande/scan lancé, la liste des requêtes HTTP réellement
émises par WOMA vers la cible et les réponses reçues. Objectif : permettre à
l'opérateur de **contrôler honnêtement ce qui sort de son serveur** (en-têtes,
corps) et ce que la cible renvoie — par exemple vérifier qu'aucune information
réelle (IP, identité) ne fuit, et comparer requête/réponse de chaque côté.

Caractéristiques assumées :
- Journal **en mémoire uniquement** (jamais écrit sur disque), vidé au redémarrage
  et effaçable à la demande.
- Les en-têtes sont montrés **tels qu'ils partent réellement** (pas de masquage) :
  c'est tout l'intérêt de l'outil — voir exactement ce qui est transmis. Ces
  journaux restent locaux et ne concernent que vos propres audits.
- Bornes mémoire : nombre de sessions, d'échanges par session et taille des corps.

Usage sans interblocage : un verrou protège les écritures ; une « session
courante » globale reçoit les échanges enregistrés entre begin() et end().
L'outil étant local et séquentiel (une commande à la fois), ce modèle suffit.
"""

import threading
import time
from collections import deque
from typing import Dict, List, Optional

_MAX_SESSIONS = 80           # nombre de sessions conservées (file glissante)
_MAX_EXCHANGES = 500         # échanges max par session
_BODY_SNIPPET = 4096         # taille max d'un extrait de corps
_HEADER_VAL = 2048           # taille max d'une valeur d'en-tête affichée

_LOCK = threading.RLock()
_SESSIONS: "deque[Dict]" = deque(maxlen=_MAX_SESSIONS)
_CURRENT: Optional[Dict] = None
_SEQ = 0


def _now() -> float:
    return time.time()


def _clip_headers(headers: Dict) -> Dict:
    """Copie des en-têtes, valeurs très longues tronquées (lisibilité).
    Aucun masquage : on montre ce qui part réellement."""
    out = {}
    for k, v in (headers or {}).items():
        sv = str(v)
        if len(sv) > _HEADER_VAL:
            sv = sv[:_HEADER_VAL] + f"… (+{len(sv) - _HEADER_VAL} car.)"
        out[str(k)] = sv
    return out


def begin(label: str, target: str = '', meta: Optional[Dict] = None) -> str:
    """Ouvre une nouvelle session d'échanges (termine la précédente si ouverte).
    Renvoie l'identifiant de session."""
    global _CURRENT, _SEQ
    with _LOCK:
        if _CURRENT is not None and not _CURRENT.get('ended'):
            _CURRENT['ended'] = _now()
        _SEQ += 1
        sid = f"exch-{int(_now())}-{_SEQ}"
        session = {
            'id': sid,
            'label': label or 'Commande',
            'target': target or '',
            'started': _now(),
            'ended': None,
            'meta': meta or {},
            'exchanges': [],
        }
        _SESSIONS.append(session)
        _CURRENT = session
        return sid


def record(method: str, url: str, req_headers: Optional[Dict] = None,
           req_body=None, status: Optional[int] = None,
           resp_headers: Optional[Dict] = None, resp_size: Optional[int] = None,
           resp_snippet: Optional[str] = None, duration_ms: Optional[int] = None,
           via: str = '', error: Optional[str] = None) -> None:
    """Ajoute un échange à la session courante (ignoré si aucune session ouverte)."""
    with _LOCK:
        s = _CURRENT
        if s is None or s.get('ended'):
            return
        if len(s['exchanges']) >= _MAX_EXCHANGES:
            return
        body = None
        if req_body is not None:
            try:
                if isinstance(req_body, (bytes, bytearray)):
                    body = f"<{len(req_body)} octets binaires>"
                else:
                    sv = str(req_body)
                    body = sv[:_BODY_SNIPPET] + ('…' if len(sv) > _BODY_SNIPPET else '')
            except Exception:
                body = None
        snip = None
        if resp_snippet is not None:
            snip = resp_snippet[:_BODY_SNIPPET] + ('…' if len(resp_snippet) > _BODY_SNIPPET else '')
        s['exchanges'].append({
            'ts': _now(),
            'method': method,
            'url': url,
            'req_headers': _clip_headers(req_headers or {}),
            'req_body': body,
            'status': status,
            'resp_headers': _clip_headers(resp_headers or {}),
            'resp_size': resp_size,
            'resp_snippet': snip,
            'duration_ms': duration_ms,
            'via': via,
            'error': error,
        })


def end(session_id: Optional[str] = None) -> None:
    """Clôt la session courante (ou celle d'identifiant donné)."""
    global _CURRENT
    with _LOCK:
        if session_id:
            for s in _SESSIONS:
                if s['id'] == session_id and not s.get('ended'):
                    s['ended'] = _now()
            return
        if _CURRENT is not None and not _CURRENT.get('ended'):
            _CURRENT['ended'] = _now()


def get(session_id: str) -> Optional[Dict]:
    with _LOCK:
        for s in _SESSIONS:
            if s['id'] == session_id:
                return _copy(s)
    return None


def list_summaries() -> List[Dict]:
    """Résumés (sans le détail des échanges), du plus récent au plus ancien."""
    with _LOCK:
        out = []
        for s in _SESSIONS:
            meta = s.get('meta', {}) or {}
            out.append({
                'id': s['id'],
                'label': s['label'],
                'target': s['target'],
                'started': s['started'],
                'ended': s['ended'],
                'count': len(s['exchanges']),
                'mode_label': meta.get('mode_label', ''),
                'anonymizing': meta.get('anonymizing'),
            })
        out.reverse()
        return out


def clear() -> int:
    """Vide tout le journal. Renvoie le nombre de sessions supprimées."""
    global _CURRENT
    with _LOCK:
        n = len(_SESSIONS)
        _SESSIONS.clear()
        _CURRENT = None
        return n


def _copy(s: Dict) -> Dict:
    """Copie superficielle sûre pour la sérialisation JSON."""
    return {
        'id': s['id'], 'label': s['label'], 'target': s['target'],
        'started': s['started'], 'ended': s['ended'], 'meta': s.get('meta', {}),
        'exchanges': list(s['exchanges']),
    }
