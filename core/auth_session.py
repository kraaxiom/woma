# core/auth_session.py
"""
Connexion automatique pour l'audit authentifié (étape « connexion enregistrée »).

WOMA se connecte lui-même à l'application auditée (formulaire HTML ou API JSON),
à travers le client HTTP sécurisé (donc Tor si l'anonymat est actif), capture la
session obtenue (cookies et/ou jeton) et la renvoie pour alimenter `scan_auth`
(voir core/secure_http_client.py). Les modules d'audit réutilisent ensuite cette
session, qui n'est envoyée QU'À l'hôte audité.

Conçu pour un audit AUTORISÉ : on se connecte avec des identifiants fournis par
le propriétaire du système. Les identifiants et la session ne sont jamais
journalisés ni écrits dans les rapports.
"""

import json
import copy
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.secure_http_client import SecureHTTPClient
from utils.logger import get_logger

logger = get_logger()

# Clés fréquentes où un jeton d'authentification se trouve dans une réponse JSON
_TOKEN_KEYS = ('token', 'access_token', 'accessToken', 'jwt', 'id_token',
               'authentication.token', 'data.token', 'data.access_token')


def _dig(obj, dotted: str):
    """Récupère une valeur imbriquée via un chemin « a.b.c » (ou None)."""
    cur = obj
    for part in dotted.split('.'):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, str) else None


def _find_token(body_text: str, explicit_key: Optional[str]) -> Optional[str]:
    """Cherche un jeton dans une réponse JSON (clé explicite, sinon clés usuelles)."""
    try:
        data = json.loads(body_text)
    except (ValueError, TypeError):
        return None
    if explicit_key:
        return _dig(data, explicit_key)
    for key in _TOKEN_KEYS:
        tok = _dig(data, key)
        if tok and len(tok) >= 16:   # un jeton crédible, pas un petit champ
            return tok
    return None


class FormLogin:
    """Réalise une connexion et capture la session (cookies + jeton éventuel)."""

    def __init__(self, config: Dict):
        self.config = config

    async def login(self, login_url: str, fields: Dict[str, str],
                    content_type: str = 'form', method: str = 'POST',
                    token_key: Optional[str] = None,
                    success_contains: Optional[str] = None,
                    verify_url: Optional[str] = None) -> Dict:
        """Se connecte et renvoie un dict :
          { 'ok': bool, 'scope_host': str, 'cookies': str, 'bearer': str|None,
            'status': int, 'detail': str }

        - content_type : 'form' (x-www-form-urlencoded) ou 'json'.
        - token_key    : chemin du jeton dans la réponse JSON (sinon auto-détecté).
        - success_contains : texte attendu dans la réponse en cas de succès.
        - verify_url   : URL protégée pour confirmer que la session fonctionne.
        Aucune valeur sensible n'est journalisée."""
        host = SecureHTTPClient._host_only(urlparse(login_url).netloc)

        # Client dédié avec un vrai cookie jar scellé à l'hôte (capture la session)
        cfg = copy.deepcopy(self.config)
        cfg['scan_auth'] = {'enabled': True, 'keep_jar': True, 'scope_host': host,
                            'cookies': '', 'headers': {}}
        client = SecureHTTPClient(cfg)
        try:
            if content_type == 'json':
                kwargs = {'data': json.dumps(fields),
                          'headers': {'Content-Type': 'application/json', 'Accept': 'application/json'}}
            else:
                kwargs = {'data': fields}   # aiohttp encode en x-www-form-urlencoded

            body, status, _ = await client.request(method.upper(), login_url, **kwargs)

            bearer = _find_token(body, token_key)
            cookies = await self._jar_cookies(client, host)

            # Une connexion a réussi si : on a un jeton, OU des cookies de session,
            # OU la réponse contient le marqueur de succès attendu, avec un code 2xx.
            ok = bool(bearer or cookies or (success_contains and success_contains in body))
            ok = ok and (200 <= status < 400)

            # Vérification optionnelle sur une URL protégée
            verified = None
            if ok and verify_url:
                v_cfg = copy.deepcopy(self.config)
                v_cfg['scan_auth'] = {
                    'enabled': True, 'keep_jar': False, 'scope_host': host,
                    'cookies': cookies,
                    'headers': {'Authorization': f'Bearer {bearer}'} if bearer else {},
                }
                vclient = SecureHTTPClient(v_cfg)
                try:
                    _, vstatus, _ = await vclient.get(verify_url)
                    verified = (200 <= vstatus < 300)
                    ok = ok and verified
                finally:
                    await vclient.close()

            detail = ('Connexion réussie' if ok else
                      f'Échec de connexion (code {status})')
            logger.info(f"Connexion d'audit sur {host} : {'succès' if ok else 'échec'} "
                        f"(identifiants et session non journalisés).")
            return {'ok': ok, 'scope_host': host, 'cookies': cookies,
                    'bearer': bearer, 'status': status, 'verified': verified,
                    'detail': detail}
        finally:
            await client.close()

    @staticmethod
    async def _jar_cookies(client: SecureHTTPClient, host: str) -> str:
        """Sérialise les cookies du jar pour l'hôte en « nom=valeur; ... »."""
        session = await client._get_session()
        pairs: List[str] = []
        try:
            for morsel in session.cookie_jar:
                dom = (morsel.get('domain') or '').lstrip('.').lower()
                if not dom or host == dom or host.endswith('.' + dom):
                    pairs.append(f"{morsel.key}={morsel.value}")
        except Exception:
            pass
        return '; '.join(pairs)
