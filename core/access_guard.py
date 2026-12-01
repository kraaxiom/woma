# core/access_guard.py
"""
Garde d'accès de l'interface WOMA (mode Web et futur mode Desktop).

Regroupe les contrôles indépendants de Flask pour pouvoir les tester seuls :
  - politique d'identifiant / de mot de passe (configuration initiale) ;
  - limitation des tentatives de connexion par adresse IP (anti-force brute) ;
  - validation de l'en-tête Host (anti DNS rebinding sur le serveur local) ;
  - validation de l'en-tête Origin / Referer des requêtes qui modifient l'état
    (anti-CSRF : le navigateur renvoie automatiquement les identifiants
    HTTP Basic mis en cache, y compris vers une requête déclenchée par un
    site tiers).
"""

import re
import threading
import time
from typing import Optional, Set, Tuple
from urllib.parse import urlsplit

# ----------------------------------------------------------------------------
# Politique d'identifiants
# ----------------------------------------------------------------------------

USERNAME_RE = re.compile(r'^[A-Za-z0-9._-]{3,32}$')
PASSWORD_MIN_LEN = 12
# Borne haute : le hachage (scrypt) est volontairement coûteux, un mot de passe
# énorme ne doit pas permettre de saturer le CPU.
PASSWORD_MAX_LEN = 128


def validate_credentials(username: str, password: str, confirm: str) -> list:
    """Retourne la liste des erreurs (vide si les identifiants sont acceptables).
    Les messages sont destinés à l'utilisateur : en français, sans détail technique."""
    errors = []
    if not USERNAME_RE.match(username or ''):
        errors.append("L'identifiant doit contenir de 3 à 32 caractères "
                      "(lettres, chiffres, point, tiret ou tiret bas).")
    password = password or ''
    if len(password) < PASSWORD_MIN_LEN or len(password) > PASSWORD_MAX_LEN:
        errors.append(f"Le mot de passe doit contenir entre {PASSWORD_MIN_LEN} "
                      f"et {PASSWORD_MAX_LEN} caractères.")
    if not (re.search(r'[a-z]', password) and re.search(r'[A-Z]', password)
            and re.search(r'\d', password) and re.search(r'[^A-Za-z0-9]', password)):
        errors.append("Le mot de passe doit contenir au moins une minuscule, "
                      "une majuscule, un chiffre et un caractère spécial.")
    if username and password and username.lower() in password.lower():
        errors.append("Le mot de passe ne doit pas contenir l'identifiant.")
    if password != (confirm or ''):
        errors.append("Les deux mots de passe ne correspondent pas.")
    return errors


# ----------------------------------------------------------------------------
# Limitation des tentatives de connexion
# ----------------------------------------------------------------------------

class LoginRateLimiter:
    """Blocage temporaire et progressif par adresse IP après des échecs répétés.

    - `max_failures` échecs consécutifs → blocage de `base_lock` secondes ;
    - chaque nouveau blocage double la durée, plafonnée à `max_lock` ;
    - une connexion réussie remet le compteur de l'IP à zéro.
    Mémoire du processus uniquement (remis à zéro au redémarrage) : suffisant
    pour une instance unique ; une instance multi-processus sur VPS devra
    partager cet état (ex. Redis)."""

    def __init__(self, max_failures: int = 5, base_lock: int = 60, max_lock: int = 900,
                 max_entries: int = 10000):
        self.max_failures = max_failures
        self.base_lock = base_lock
        self.max_lock = max_lock
        self.max_entries = max_entries
        self._state = {}   # ip -> [échecs, nb_blocages, bloqué_jusqu_à]
        self._lock = threading.Lock()

    def retry_after(self, ip: str) -> int:
        """Secondes restantes de blocage pour cette IP (0 si non bloquée)."""
        with self._lock:
            entry = self._state.get(ip)
            if not entry:
                return 0
            remaining = int(entry[2] - time.monotonic())
            return remaining if remaining > 0 else 0

    def register_failure(self, ip: str) -> int:
        """Enregistre un échec ; retourne la durée de blocage appliquée (0 sinon)."""
        with self._lock:
            if ip not in self._state and len(self._state) >= self.max_entries:
                # Évite une croissance mémoire illimitée (IP usurpées en masse) :
                # on purge les entrées dont le blocage est terminé.
                now = time.monotonic()
                self._state = {k: v for k, v in self._state.items() if v[2] > now}
            entry = self._state.setdefault(ip, [0, 0, 0.0])
            entry[0] += 1
            if entry[0] >= self.max_failures:
                duration = min(self.base_lock * (2 ** entry[1]), self.max_lock)
                entry[0] = 0
                entry[1] += 1
                entry[2] = time.monotonic() + duration
                return duration
            return 0

    def register_success(self, ip: str) -> None:
        with self._lock:
            self._state.pop(ip, None)


# ----------------------------------------------------------------------------
# Host / Origin
# ----------------------------------------------------------------------------

LOOPBACK_HOSTS = {'127.0.0.1', 'localhost', '::1'}


def _strip_port(host: str) -> str:
    """'127.0.0.1:5000' → '127.0.0.1' ; '[::1]:5000' → '::1'."""
    host = (host or '').strip().lower()
    if host.startswith('['):
        return host[1:host.find(']')] if ']' in host else host
    if host.count(':') == 1:
        return host.split(':', 1)[0]
    return host


def build_allowed_hosts(bind_host: str, configured: Optional[str]) -> Optional[Set[str]]:
    """Ensemble des noms d'hôte acceptés dans l'en-tête Host.

    - `configured` (WOMA_ALLOWED_HOSTS, séparés par des virgules) est prioritaire ;
    - sinon, serveur lié au loopback → uniquement les noms loopback ;
    - sinon (exposition réseau sans liste explicite) → None = pas de contrôle,
      comportement historique conservé (un avertissement est affiché)."""
    if configured:
        hosts = {_strip_port(h) for h in configured.split(',') if h.strip()}
        return hosts or None
    if _strip_port(bind_host) in LOOPBACK_HOSTS:
        return set(LOOPBACK_HOSTS)
    return None


def host_allowed(host_header: str, allowed: Optional[Set[str]]) -> bool:
    if allowed is None:
        return True
    return _strip_port(host_header) in allowed


def same_origin(origin: Optional[str], referer: Optional[str], host_header: str) -> bool:
    """Vrai si la requête provient de l'interface WOMA elle-même.

    Les navigateurs envoient toujours Origin sur un POST inter-sites ; à défaut
    on se rabat sur Referer. Sans aucun des deux (curl, scripts), la requête
    n'est pas d'origine navigateur tierce : elle est acceptée (l'authentification
    reste exigée par ailleurs)."""
    source = origin if origin and origin != 'null' else referer
    if origin == 'null':
        # Origine opaque (iframe sandbox, fichier local…) : jamais légitime ici.
        return False
    if not source:
        return True
    return urlsplit(source).netloc.lower() == (host_header or '').strip().lower()


def parse_origins(value: Optional[str]) -> Tuple[str, ...]:
    """Liste des origines CORS autorisées (WOMA_CORS_ORIGINS), vide par défaut."""
    if not value:
        return tuple()
    return tuple(o.strip() for o in value.split(',') if o.strip())
