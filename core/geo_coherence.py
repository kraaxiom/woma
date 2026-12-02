# core/geo_coherence.py
"""
WOMA — Cohérence d'identité par pays.

Quand l'utilisateur choisit un pays de sortie (Tor ou proxy), on aligne TOUTE
l'identité sur ce pays pour éviter les incohérences qui trahissent un outil :
- langue envoyée (Accept-Language) — appliquée immédiatement au trafic HTTP ;
- fuseau horaire et géolocalisation (lat/lon, ville) — appliqués au rendu
  navigateur (Chromium/Playwright, voir core/renderer.py).

Honnêteté : sur le trafic HTTP brut, seule la langue est réellement transmise
(aucun navigateur n'envoie sa position en HTTP). Le fuseau et le GPS ne prennent
effet que lors d'un rendu navigateur. Ce module centralise la cohérence ;
l'application au rendu se fait dans le renderer.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional

_DB_PATH = Path(__file__).parent.parent / "data" / "geo" / "country_profiles.json"


def _load() -> Dict:
    try:
        return json.loads(_DB_PATH.read_text(encoding='utf-8')).get('countries', {})
    except Exception:
        return {}


_COUNTRIES = _load()


def available_countries() -> List[Dict]:
    """Liste des pays disponibles (code + nom) pour l'interface."""
    return sorted(
        [{'code': cc.upper(), 'name': p.get('name', cc.upper())}
         for cc, p in _COUNTRIES.items()],
        key=lambda x: x['name'])


def get_profile(cc: str) -> Optional[Dict]:
    return _COUNTRIES.get((cc or '').strip().lower())


def apply_country(config: Dict, cc: str) -> Dict:
    """Aligne l'identité (langue, fuseau, GPS) sur le pays `cc`. Mute `config`
    et renvoie le profil appliqué, ou {'error': ...} si le pays est inconnu."""
    cc = (cc or '').strip().lower()
    prof = _COUNTRIES.get(cc)
    if not prof:
        return {'error': f"Pays inconnu : {cc.upper()}. Voir la liste des pays disponibles."}
    # Langue → trafic HTTP (Accept-Language, via core/anonymizer.py)
    config.setdefault('browser', {})['languages'] = prof['lang']
    config['browser']['timezone'] = prof['timezone']
    # Fuseau + GPS → rendu navigateur
    config.setdefault('gps', {}).update({
        'spoofed': True, 'lat': prof['lat'], 'lon': prof['lon'],
        'accuracy': config.get('gps', {}).get('accuracy', 20),
        'country': cc.upper(), 'city': prof['city'], 'timezone': prof['timezone'],
    })
    return {'country': cc.upper(), 'name': prof['name'], 'timezone': prof['timezone'],
            'languages': prof['lang'], 'lat': prof['lat'], 'lon': prof['lon'],
            'city': prof['city']}


def render_identity(config: Dict) -> Dict:
    """Construit les paramètres d'identité pour le rendu navigateur (Playwright)
    à partir de la config : geolocation, locale, timezone_id. Vide si non pertinent."""
    out = {}
    gps = config.get('gps', {}) or {}
    browser = config.get('browser', {}) or {}
    if gps.get('spoofed'):
        try:
            out['geolocation'] = {'latitude': float(gps['lat']),
                                  'longitude': float(gps['lon']),
                                  'accuracy': float(gps.get('accuracy', 20))}
        except (KeyError, TypeError, ValueError):
            pass
    tz = gps.get('timezone') or browser.get('timezone')
    if tz:
        out['timezone_id'] = tz
    # Locale depuis la 1re langue d'Accept-Language (ex. "fr-CI,..." → "fr-CI")
    langs = browser.get('languages', '')
    if langs:
        out['locale'] = langs.split(',')[0].strip()
    return out
