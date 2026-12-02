# core/anonymity.py
"""
WOMA — Résolution du mode d'anonymat.

Point unique qui traduit la configuration (`anonymity.mode`) en une
**spécification de connexion** consommée par le client HTTP sécurisé
(core/secure_http_client.py). Permet de choisir COMMENT le trafic d'audit sort :

- tor    : réseau Tor (défaut) ;
- proxy  : un proxy SOCKS5/HTTP fourni par l'utilisateur ;
- ssh    : tunnel SSH dynamique vers SON serveur (sortie = IP du serveur) ;
- chain  : cascade de plusieurs proxys, ou rotation d'un pool ;
- direct : aucune anonymisation (IP réelle exposée).

Rétro-compatibilité : si le bloc `anonymity` est absent, le mode est déduit de
`proxy.enabled` / `proxy.socks` — le comportement historique (Tor par défaut)
est donc préservé.
"""

import random
from typing import Dict, List, Optional
from urllib.parse import urlparse

from aiohttp_socks import ProxyType

MODES = ('tor', 'proxy', 'ssh', 'chain', 'direct')


def get_mode(config: Dict) -> str:
    """Mode d'anonymat effectif (avec rétro-compatibilité)."""
    anon = config.get('anonymity') or {}
    mode = anon.get('mode')
    if mode in MODES:
        return mode
    # Rétro-compat : déduire du bloc proxy historique
    px = config.get('proxy', {}) or {}
    if not px.get('enabled', False):
        return 'direct'
    socks = px.get('socks', '') or ''
    if socks and '9050' not in socks and '9150' not in socks:
        return 'proxy'
    return 'tor'


def _ptype_from_scheme(url: str) -> Optional[ProxyType]:
    u = (url or '').lower()
    if u.startswith('socks5'):
        return ProxyType.SOCKS5
    if u.startswith('socks4'):
        return ProxyType.SOCKS4
    if u.startswith(('http://', 'https://')):
        return ProxyType.HTTP
    return None


def parse_proxy_url(url: str, username: str = '', password: str = '') -> Optional[Dict]:
    """Décompose une URL de proxy en {ptype, host, port, url, username, password}."""
    ptype = _ptype_from_scheme(url)
    if not ptype:
        return None
    p = urlparse(url)
    if not p.hostname or not p.port:
        return None
    # Identifiants dans l'URL (socks5://user:pass@host:port) sinon paramètres
    user = p.username or username or ''
    pwd = p.password or password or ''
    return {'ptype': ptype, 'host': p.hostname, 'port': p.port,
            'url': url, 'username': user, 'password': pwd}


def resolve(config: Dict) -> Dict:
    """Retourne la spécification de connexion pour le mode d'anonymat actif.

    Clés : mode, kind ('direct'|'single'|'chain'), anonymizing (bool), label,
    et selon kind : (url/ptype/host/port/username/password) ou (urls, infos).
    `error` est renseigné si le mode ne peut pas être satisfait (config manquante)."""
    mode = get_mode(config)
    anon = config.get('anonymity') or {}
    px = config.get('proxy', {}) or {}
    auth = px.get('authentication', {}) or {}

    if mode == 'direct':
        return {'mode': 'direct', 'kind': 'direct', 'anonymizing': False,
                'label': 'Direct (IP réelle)', 'error': None,
                'note': "Aucune anonymisation : votre IP réelle est exposée à la cible."}

    if mode == 'tor':
        # Le client gère l'auto-détection 9050/9150 ; on fournit l'URL de base.
        url = px.get('socks', '') or 'socks5://127.0.0.1:9050'
        info = parse_proxy_url(url)
        if not info:
            return {'mode': 'tor', 'kind': 'direct', 'anonymizing': False,
                    'error': "URL Tor invalide (attendu socks5://127.0.0.1:9050).",
                    'label': 'Tor (mal configuré)'}
        info.update({'mode': 'tor', 'kind': 'single', 'anonymizing': True,
                     'tor': True, 'error': None,
                     'label': 'Tor' + (f" — sortie {anon.get('exit_country')}"
                                       if anon.get('exit_country') else '')})
        return info

    if mode == 'proxy':
        url = px.get('socks', '') or px.get('http', '') or px.get('https', '')
        if not url:
            return {'mode': 'proxy', 'kind': 'direct', 'anonymizing': False,
                    'error': "Mode proxy sans URL : renseignez un proxy SOCKS5/HTTP.",
                    'label': 'Proxy (non configuré)'}
        info = parse_proxy_url(url, auth.get('username', ''), auth.get('password', ''))
        if not info:
            return {'mode': 'proxy', 'kind': 'direct', 'anonymizing': False,
                    'error': f"URL de proxy invalide : {url}", 'label': 'Proxy (invalide)'}
        info.update({'mode': 'proxy', 'kind': 'single', 'anonymizing': True, 'error': None,
                     'label': f"Proxy {info['host']}:{info['port']}"})
        return info

    if mode == 'chain':
        chain = anon.get('chain', {}) or {}
        urls = [u for u in (chain.get('urls') or []) if u]
        if not urls:
            return {'mode': 'chain', 'kind': 'direct', 'anonymizing': False,
                    'error': "Mode chaîne sans proxys : ajoutez au moins une URL.",
                    'label': 'Chaîne (vide)'}
        strategy = (chain.get('strategy') or 'cascade').lower()
        if strategy == 'rotate':
            # Rotation : on choisit un proxy au hasard pour cette session
            info = parse_proxy_url(random.choice(urls))
            if not info:
                return {'mode': 'chain', 'kind': 'direct', 'anonymizing': False,
                        'error': "URL de proxy invalide dans le pool.", 'label': 'Chaîne (invalide)'}
            info.update({'mode': 'chain', 'kind': 'single', 'anonymizing': True, 'error': None,
                         'label': f"Rotation ({len(urls)} proxys)"})
            return info
        # Cascade : tous les proxys en série
        valid = [u for u in urls if parse_proxy_url(u)]
        if not valid:
            return {'mode': 'chain', 'kind': 'direct', 'anonymizing': False,
                    'error': "Aucune URL de proxy valide dans la chaîne.", 'label': 'Chaîne (invalide)'}
        return {'mode': 'chain', 'kind': 'chain', 'anonymizing': True, 'error': None,
                'urls': valid, 'label': f"Chaîne de {len(valid)} proxys"}

    if mode == 'ssh':
        # Le tunnel SSH est géré par core/ssh_tunnel.py (démarré à la demande).
        try:
            from core.ssh_tunnel import ensure_tunnel
            res = ensure_tunnel(config)
        except Exception as e:
            return {'mode': 'ssh', 'kind': 'direct', 'anonymizing': False,
                    'error': f"Tunnel SSH indisponible : {type(e).__name__}", 'label': 'SSH (erreur)'}
        if res.get('error'):
            return {'mode': 'ssh', 'kind': 'direct', 'anonymizing': False,
                    'error': res['error'], 'label': 'SSH (erreur)'}
        info = parse_proxy_url(res['url'])
        info.update({'mode': 'ssh', 'kind': 'single', 'anonymizing': True, 'error': None,
                     'label': f"Tunnel SSH → {res.get('exit_host', 'votre serveur')}"})
        return info

    return {'mode': mode, 'kind': 'direct', 'anonymizing': False,
            'error': f"Mode d'anonymat inconnu : {mode}", 'label': mode}


def apply_identity(config: Dict, rotate: bool = False) -> Dict:
    """Applique la cohérence d'identité et, en mode Tor, le pays de sortie + la
    rotation de circuit. Mute `config` (langue/fuseau/GPS). Renvoie un résumé."""
    anon = config.get('anonymity') or {}
    mode = get_mode(config)
    cc = (anon.get('exit_country') or '').strip()
    out = {'mode': mode, 'country': cc.upper() if cc else '', 'tor': {}, 'coherence': {}}

    # Cohérence langue/fuseau/GPS alignée sur le pays choisi
    if cc and anon.get('coherence', True):
        try:
            from core.geo_coherence import apply_country
            out['coherence'] = apply_country(config, cc)
        except Exception as e:
            out['coherence'] = {'error': f'{type(e).__name__}'}

    # Tor : forcer le pays de sortie et/ou renouveler le circuit
    if mode == 'tor':
        try:
            from core.tor_control import apply_exit_country, new_identity
            if cc:
                out['tor']['country'] = apply_exit_country(config, cc)
            if rotate or anon.get('rotate_per_scan'):
                out['tor']['rotate'] = new_identity(config)
        except Exception as e:
            out['tor']['error'] = f'{type(e).__name__}'
    return out
