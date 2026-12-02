#!/usr/bin/env python3
# app.py - Serveur Flask pour WOMA
"""
WOMA - Web OWASP Massive Auditor (Interface Web)
Version avec intégration complète des scanners
"""

import asyncio
import sys
import os
import json
import threading
import queue
import uuid
import secrets
import time
import logging
from collections import deque
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
import socket
import re
import ipaddress

# Force UTF-8 pour les emojis dans les print (Windows cp1252 incompatible)
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

# ===== CONFIGURATION DES CHEMINS =====
BASE_DIR = Path(__file__).parent.absolute()
sys.path.insert(0, str(BASE_DIR))

# Chemins centralisés (config/paths.py) : ressources en lecture seule vs
# données de l'installation (identiques en mode Web ; dossier utilisateur
# du système en mode Desktop).
from config.paths import TEMPLATES_DIR, OUTPUT_DIR, REPORTS_DIR, DATA_DIR, is_desktop_mode

print(f"🚀 WOMA Web Server - {BASE_DIR}")
print(f"📁 Python path: {sys.path[0]}")

# ===== VÉRIFICATION DES IMPORTS =====
try:
    from flask import Flask, render_template, request, jsonify, send_file, Response
    from werkzeug.utils import secure_filename
    from flask_cors import CORS
    from werkzeug.security import generate_password_hash, check_password_hash
    print("✅ Flask importé")
except ImportError as e:
    print(f"❌ Flask non installé: {e}")
    sys.exit(1)

# ===== IMPORTS WOMA =====
try:
    from core.orchestrator import CommandOrchestrator
    print("✅ Orchestrator importé")
except ImportError as e:
    print(f"❌ Erreur d'import orchestrator: {e}")
    orchestrator = None

try:
    from config.settings import load_config, save_config
    print("✅ Config importé")
except ImportError as e:
    print(f"❌ Erreur d'import config: {e}")
    
    # Fallback: fonction de config simplifiée
    def load_config():
        return {
            "proxy": {"enabled": False, "http": "", "https": "", "socks": ""},
            "network": {"source_ip": "auto", "spoof_ip": True, "interface": "eth0", "dns": "8.8.8.8"},
            "request": {"rate_limit": 50, "timeout": 10, "retry": 3, "threads": 20},
            "output": {"logLevel": "INFO", "format": "HTML", "path": str(REPORTS_DIR)}
        }
    
    def save_config(config):
        pass

# Dans app.py, assurez-vous que l'import est correct
try:
    from scanners.port_scanner import PortScanner
    print("✅ PortScanner importé (Python pur)")
except ImportError as e:
    print(f"❌ Erreur d'import port_scanner: {e}")
    PortScanner = None

try:
    from scanners.service_detector import ServiceDetector
    print("✅ ServiceDetector importé")
except ImportError as e:
    print(f"❌ Erreur d'import service_detector: {e}")
    ServiceDetector = None

try:
    from scanners.technology_detector import TechnologyDetector
    print("✅ TechnologyDetector importé")
except ImportError as e:
    print(f"❌ Erreur d'import technology_detector: {e}")
    TechnologyDetector = None

try:
    from scanners.dns_scanner import DNSScanner
    print("✅ DNSScanner importé")
except ImportError as e:
    print(f"❌ Erreur d'import dns_scanner: {e}")
    DNSScanner = None

try:
    from scanners.ssl_scanner import SSLScanner
    print("✅ SSLScanner importé")
except ImportError as e:
    print(f"❌ Erreur d'import ssl_scanner: {e}")
    SSLScanner = None

try:
    from utils.logger import setup_logger
    print("✅ Logger importé")
except ImportError as e:
    print(f"❌ Erreur d'import logger: {e}")
    
    # Logger simplifié
    class SimpleLogger:
        def info(self, msg): print(f"[INFO] {msg}")
        def error(self, msg): print(f"[ERROR] {msg}")
        def warning(self, msg): print(f"[WARNING] {msg}")
        def debug(self, msg): print(f"[DEBUG] {msg}")
    
    def setup_logger(verbose=False):
        return SimpleLogger()

# Garde d'accès (politique d'identifiants, anti-force brute, Host/Origin) —
# module 100 % bibliothèque standard, voir core/access_guard.py
from core.access_guard import (
    validate_credentials, LoginRateLimiter, build_allowed_hosts,
    host_allowed, same_origin, parse_origins,
)

# ===== CONFIGURATION =====
# Dossier de templates explicite : indispensable dans un exécutable, où le
# dossier du module principal n'est pas forcément celui des ressources.
app = Flask(__name__, template_folder=str(TEMPLATES_DIR))

# CORS fermé par défaut : l'interface est servie par ce même serveur (même
# origine), elle n'a besoin d'aucune autorisation inter-origines. Une origine
# externe légitime (ex. futur front séparé) se déclare explicitement via
# WOMA_CORS_ORIGINS="https://a.example,https://b.example".
_cors_origins = parse_origins(os.environ.get('WOMA_CORS_ORIGINS'))
if _cors_origins:
    CORS(app, origins=list(_cors_origins))

# Logger
logger = setup_logger(verbose=True)

# Charger la configuration
try:
    config = load_config()
    print("✅ Configuration chargée")
except Exception as e:
    logger.error(f"Erreur chargement config: {e}")
    config = {}

# ===== AUTHENTIFICATION DE L'INTERFACE (obligatoire par défaut) =====
# WOMA peut lancer des scans réels et piloter des sessions SSH actives :
# sans ce garde-fou, quiconque atteint l'interface pourrait s'en servir comme
# rebond d'attaque ou lire les rapports d'un autre opérateur. Identifiants
# JAMAIS en clair sur disque (seul le hash est persisté).
#
# Aucun identifiant par défaut n'est livré : au premier démarrage, c'est
# l'utilisateur qui crée SON compte via un lien de configuration à usage
# unique (/setup/<token>) affiché dans la console. Le token (256 bits,
# aléatoire) empêche un tiers qui atteindrait le serveur avant l'opérateur
# de s'approprier l'installation.
_auth_cfg = config.setdefault('auth', {})
_auth_cfg.setdefault('enabled', True)

# État de la configuration initiale (None = aucune configuration en attente).
_setup_state = {'token': None, 'csrf': None}
_setup_lock = threading.Lock()
_SETUP_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{32,128}$')


def _start_setup_mode():
    """Active la configuration initiale et affiche le lien à usage unique.
    WOMA_SETUP_TOKEN permet au futur lanceur Desktop de connaître le lien
    pour l'ouvrir automatiquement ; il doit être long et aléatoire."""
    env_token = os.environ.get('WOMA_SETUP_TOKEN', '')
    _setup_state['token'] = env_token if _SETUP_TOKEN_RE.match(env_token) else secrets.token_urlsafe(32)
    _setup_state['csrf'] = secrets.token_urlsafe(32)
    port = os.environ.get('WOMA_PORT', '5000')
    print("=" * 70)
    print("🔐 PREMIER LANCEMENT — AUCUN COMPTE N'EST ENCORE CONFIGURÉ")
    print("    Créez votre identifiant et votre mot de passe en ouvrant ce lien")
    print("    (valable une seule fois, jusqu'à la création du compte) :")
    print(f"    http://127.0.0.1:{port}/setup/{_setup_state['token']}")
    print("    Sur un serveur distant, remplacez 127.0.0.1 par l'adresse du serveur.")
    print("=" * 70)


if _auth_cfg.get('enabled', True) and not _auth_cfg.get('password_hash'):
    # WOMA_ADMIN_PASSWORD (+ WOMA_ADMIN_USER) : déploiement automatisé
    # (Docker/secret). Soumis à la même politique que la configuration
    # initiale ; s'il est trop faible, on bascule sur le lien de configuration.
    _env_password = os.environ.get('WOMA_ADMIN_PASSWORD')
    _env_user = os.environ.get('WOMA_ADMIN_USER') or 'kra'
    _env_errors = validate_credentials(_env_user, _env_password, _env_password) if _env_password else ['absent']
    if not _env_errors:
        _auth_cfg['username'] = _env_user
        _auth_cfg['password_hash'] = generate_password_hash(_env_password)
        save_config(config)
        print("🔐 Compte de l'interface créé depuis WOMA_ADMIN_USER / WOMA_ADMIN_PASSWORD.")
    else:
        if _env_password:
            print("⚠️ WOMA_ADMIN_PASSWORD ignoré : il ne respecte pas la politique de mot de passe.")
        _start_setup_mode()

# Contrôles transverses (voir core/access_guard.py)
_ALLOWED_HOSTS = build_allowed_hosts(os.environ.get('WOMA_HOST', '127.0.0.1'),
                                     os.environ.get('WOMA_ALLOWED_HOSTS'))
if _ALLOWED_HOSTS is None:
    print("⚠️ WOMA_ALLOWED_HOSTS non défini alors que le serveur est exposé au réseau : "
          "l'en-tête Host n'est pas contrôlé. Définissez-le en production.")
_login_limiter = LoginRateLimiter()
_SAFE_METHODS = ('GET', 'HEAD', 'OPTIONS')


def _setup_page(status: int = 200, **context):
    """Rend la page de configuration initiale avec des en-têtes stricts
    (pas d'intégration en iframe, aucune ressource externe, pas de cache)."""
    resp = app.make_response((render_template('setup.html', **context), status))
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    # 'same-origin' et non 'no-referrer' : avec 'no-referrer', les navigateurs
    # envoient « Origin: null » à la soumission du formulaire, refusé par le
    # contrôle anti-CSRF. 'same-origin' ne transmet le lien (et son token)
    # qu'à WOMA lui-même, jamais à un site tiers.
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['Cache-Control'] = 'no-store'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'")
    return resp


@app.before_request
def _require_auth():
    """Protège TOUTES les routes (interface + API).

    Ordre des contrôles :
      1. en-tête Host autorisé (anti DNS rebinding) ;
      2. origine de la requête pour les méthodes qui modifient l'état (anti-CSRF) ;
      3. configuration initiale en attente → seule /setup/<token> est servie ;
      4. blocage temporaire de l'IP après des échecs répétés ;
      5. HTTP Basic Auth (désactivable via config.auth.enabled=false, déconseillé).
    Aucune route n'est exemptée : même /api/test renseignerait un attaquant."""
    if not host_allowed(request.host, _ALLOWED_HOSTS):
        logger.warning(f"Requête refusée : en-tête Host non autorisé depuis {request.remote_addr}")
        return Response('Requête refusée.', 400)

    if request.method not in _SAFE_METHODS and not same_origin(
            request.headers.get('Origin'), request.headers.get('Referer'), request.host):
        logger.warning(f"Requête refusée : origine externe sur {request.path} depuis {request.remote_addr}")
        return Response('Requête refusée.', 403)

    if _setup_state['token'] is not None:
        if request.endpoint == 'first_run_setup':
            return None
        if request.path.startswith('/api/'):
            return jsonify({"error": "Configuration initiale requise"}), 503
        return _setup_page(503, mode='pending')

    if not config.get('auth', {}).get('enabled', True):
        return None

    ip = request.remote_addr or 'inconnue'
    wait = _login_limiter.retry_after(ip)
    if wait:
        return Response('Trop de tentatives. Réessayez plus tard.', 429, {'Retry-After': str(wait)})

    creds = request.authorization
    valid = bool(creds) and creds.username == config['auth'].get('username') \
        and check_password_hash(config['auth'].get('password_hash', ''), creds.password or '')
    if not valid:
        if creds:
            # Premier passage du navigateur sans identifiants : pas un échec.
            locked = _login_limiter.register_failure(ip)
            logger.warning(f"Échec d'authentification depuis {ip}"
                           + (f" — IP bloquée {locked}s" if locked else ""))
        return Response(
            'Authentification requise pour accéder à WOMA.', 401,
            {'WWW-Authenticate': 'Basic realm="WOMA"'},
        )
    _login_limiter.register_success(ip)
    return None


@app.route('/setup/<token>', methods=['GET', 'POST'])
def first_run_setup(token):
    """Configuration initiale : création du compte de l'interface.
    Lien à usage unique ; désactivé définitivement dès que le compte existe."""
    expected = _setup_state['token']
    if expected is None or not secrets.compare_digest(token.encode(), expected.encode()):
        logger.warning(f"Lien de configuration initiale invalide depuis {request.remote_addr}")
        return jsonify({"error": "Not found"}), 404

    if request.method == 'GET':
        return _setup_page(mode='form', csrf=_setup_state['csrf'], errors=[], username='')

    csrf = request.form.get('csrf', '')
    if not secrets.compare_digest(csrf.encode(), (_setup_state['csrf'] or '').encode()):
        return _setup_page(403, mode='form', csrf=_setup_state['csrf'], username='',
                           errors=["Le formulaire a expiré. Rechargez la page et recommencez."])

    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''
    errors = validate_credentials(username, password, request.form.get('confirm') or '')
    if errors:
        return _setup_page(400, mode='form', csrf=_setup_state['csrf'], errors=errors, username=username)

    with _setup_lock:
        # Deux soumissions simultanées : seule la première crée le compte.
        if _setup_state['token'] is None:
            return jsonify({"error": "Not found"}), 404
        new_hash = generate_password_hash(password)
        _auth_cfg.update({'enabled': True, 'username': username, 'password_hash': new_hash})
        save_config(config)
        # save_config n'élève pas d'exception en cas d'échec : on relit le
        # fichier pour s'assurer que le compte est réellement persisté.
        try:
            persisted = load_config().get('auth', {}).get('password_hash') == new_hash
        except Exception as e:
            logger.error(f"Vérification de la configuration initiale impossible : {e}")
            persisted = False
        if not persisted:
            _auth_cfg.pop('password_hash', None)
            logger.error("Configuration initiale : échec d'enregistrement du compte")
            return _setup_page(500, mode='form', csrf=_setup_state['csrf'], username=username,
                               errors=["Impossible d'enregistrer le compte. Consultez les journaux."])
        _setup_state['token'] = None
        _setup_state['csrf'] = None

    logger.info("Configuration initiale terminée : compte de l'interface créé")
    return _setup_page(mode='done', username=username)


# Initialiser l'orchestrateur
orchestrator = None
# Initialiser l'orchestrateur
try:
    orchestrator = CommandOrchestrator(config)
    print("✅ Orchestrateur initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation orchestrateur: {e}")
    orchestrator = None

# Initialiser le moteur d'exploitation
exploit_engine = None
try:
    from core.exploiter import ExploitEngine
    exploit_engine = ExploitEngine(config)
    print("✅ Moteur d'exploitation initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation moteur d'exploitation: {e}")
    exploit_engine = None

# Initialiser le moteur de cartographie (architecture du site)
mapper_engine = None
try:
    from core.mapper import MapperEngine
    mapper_engine = MapperEngine(config)
    print("✅ Moteur de cartographie initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation moteur de cartographie: {e}")
    mapper_engine = None

# Registre des sessions SSH actives (kra ssh-connect / ssh-repertory / ssh-file / ssh-sysinfo)
# Mémoire process UNIQUEMENT — jamais persisté sur disque (voir core/ssh_client.py)
_ssh_sessions: Dict[str, object] = {}
_ssh_sessions_lock = threading.Lock()

SSHAuditSession = None
try:
    from core.ssh_client import SSHAuditSession
    print("✅ Module d'audit SSH disponible")
except Exception as e:
    logger.error(f"Erreur initialisation module SSH (asyncssh manquant ?): {e}")
    SSHAuditSession = None

# Initialiser le moteur d'audit fichier/dossier ciblé (kra file / kra doss)
inspector_engine = None
try:
    from core.file_doss_inspector import InspectorEngine
    inspector_engine = InspectorEngine(config)
    print("✅ Moteur d'audit fichier/dossier initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation moteur d'audit fichier/dossier: {e}")
    inspector_engine = None

# Initialiser le moteur OSINT de domaine (sous-domaines + infos)
domain_recon_engine = None
try:
    from core.domain_recon import DomainReconEngine
    domain_recon_engine = DomainReconEngine(config)
    print("✅ Moteur OSINT de domaine initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation moteur OSINT: {e}")
    domain_recon_engine = None

# Scans récurrents (kra schedule) — voir core/scheduler.py pour les limites
# honnêtes (pas un vrai cron système, actif seulement tant que ce process tourne)
scheduler = None
try:
    from core.scheduler import RecurringScanScheduler
    scheduler = RecurringScanScheduler(config)
    print("✅ Planificateur de scans récurrents initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation du planificateur : {e}")
    scheduler = None

# Initialiser le générateur de rapports (pour que les scans GUI produisent aussi un HTML)
report_generator = None
try:
    from core.reporter import ReportGenerator
    report_generator = ReportGenerator(config)
    print("✅ Générateur de rapports initialisé")
except Exception as e:
    logger.error(f"Erreur initialisation générateur de rapports: {e}")
    report_generator = None

# Initialiser les scanners
port_scanner = None
if PortScanner:
    try:
        port_scanner = PortScanner(config)
        print("✅ PortScanner initialisé")
    except Exception as e:
        logger.error(f"Erreur initialisation PortScanner: {e}")

service_detector = None
if ServiceDetector:
    try:
        service_detector = ServiceDetector(config)
        print("✅ ServiceDetector initialisé")
    except Exception as e:
        logger.error(f"Erreur initialisation ServiceDetector: {e}")

technology_detector = None
if TechnologyDetector:
    try:
        technology_detector = TechnologyDetector(config)
        print("✅ TechnologyDetector initialisé")
    except Exception as e:
        logger.error(f"Erreur initialisation TechnologyDetector: {e}")

# ===== SYSTÈME DE SESSIONS DE SCAN (progression en temps réel) =====
class ScanSession:
    """Capture les logs d'un scan et les met à disposition via polling"""
    def __init__(self, scan_id: str, target: str, command: str):
        self.scan_id = scan_id
        self.target = target
        self.command = command
        self.lines = deque(maxlen=2000)
        self.done = False
        self.result = None
        self.error = None
        self.started_at = datetime.now().isoformat()
        self._lock = threading.Lock()

    def log(self, msg: str, level: str = 'info'):
        with self._lock:
            self.lines.append({
                'ts': datetime.now().strftime('%H:%M:%S'),
                'msg': str(msg).strip(),
                'level': level
            })

    def get_since(self, idx: int):
        with self._lock:
            lines = list(self.lines)
        return lines[idx:]

    def finish(self, result=None, error=None):
        self.result = result
        self.error = str(error) if error else None
        self.done = True

# Registre global des sessions de scan
_scan_sessions: Dict[str, ScanSession] = {}
_sessions_lock = threading.Lock()

class SessionLogHandler(logging.Handler):
    """Handler qui copie les logs Python vers une ScanSession"""
    def __init__(self, session: ScanSession):
        super().__init__()
        self.session = session

    def emit(self, record):
        try:
            msg = self.format(record)
            level = record.levelname.lower()
            self.session.log(msg, level)
        except Exception:
            pass

def _anonymity_gate():
    """Garde-fou : selon le MODE d'anonymat actif (core/anonymity.py), si
    l'anonymat est requis (fail_closed) mais indisponible, retourne un message
    d'erreur clair. Sinon None (scan autorisé). Évite les fuites d'IP et les
    107 échecs de modules illisibles."""
    import socket as _sock
    from urllib.parse import urlparse as _up
    from core.anonymity import resolve as _resolve_anon

    fail_closed = config.get('proxy', {}).get('fail_closed', True)
    try:
        spec = _resolve_anon(config)
    except Exception as e:
        return f"Mode d'anonymat illisible : {type(e).__name__}."

    # Mode direct : l'utilisateur a explicitement choisi de ne pas s'anonymiser.
    if spec.get('kind') == 'direct' and spec.get('mode') == 'direct':
        return None
    # Mode anonymisant mais mal configuré
    if spec.get('kind') == 'direct':
        if not fail_closed:
            return None
        return (spec.get('error') or "Anonymat requis mais indisponible.") + \
               " Corrigez le mode (kra anon mode ...) ou désactivez fail_closed."
    if not fail_closed:
        return None

    def _reachable(host, port):
        try:
            with _sock.create_connection((host, port), timeout=2):
                return True
        except Exception:
            return False

    # Point d'entrée à sonder : hôte:port du proxy unique, ou 1er maillon de la chaîne
    if spec.get('kind') == 'chain':
        p = _up(spec['urls'][0])
        host, port = p.hostname, p.port
    else:
        host, port = spec.get('host'), spec.get('port')
    if not host or not port:
        return "Mode d'anonymat mal configuré (hôte/port du proxy manquant)."

    # Auto-détection Tor (9050 service / 9150 Tor Browser)
    candidates = [port]
    if spec.get('tor') and host in ('127.0.0.1', 'localhost', '::1'):
        candidates += [pt for pt in (9050, 9150) if pt != port]
    if any(_reachable(host, c) for c in candidates):
        return None
    return (f"Anonymat requis ({spec.get('label', '?')}) mais le proxy ne répond pas "
            f"({host}:{port}). Démarrez-le, basculez de mode (« kra anon mode ... »), "
            f"ou désactivez fail_closed pour scanner sans anonymat.")


def _run_scan_in_background(session: ScanSession, coroutine_factory):
    """Exécute un coroutine dans un thread dédié avec son propre event loop"""
    def worker():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        # Attacher notre handler de log au root logger pour capturer tout
        handler = SessionLogHandler(session)
        handler.setFormatter(logging.Formatter('%(message)s'))
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)

        try:
            result = loop.run_until_complete(coroutine_factory())
            session.finish(result=result)
        except Exception as e:
            session.log(f"[ERREUR] {e}", 'error')
            session.finish(error=e)
        finally:
            root_logger.removeHandler(handler)
            loop.close()

    t = threading.Thread(target=worker, daemon=True)
    t.start()


class _SSHLoopThread:
    """
    Thread dédié avec un event loop PERSISTANT pour toutes les connexions SSH.

    Contrairement aux autres commandes (chaque appel de _run_scan_in_background
    crée sa PROPRE boucle jetable), une connexion asyncssh reste liée à la
    boucle asyncio qui l'a créée : `kra ssh-connect` établit la connexion sur
    cette boucle, et TOUTES les commandes suivantes (ssh-repertory, ssh-file,
    ssh-sysinfo, ssh-disconnect) doivent impérativement réutiliser la MÊME
    boucle, sinon asyncssh échoue (l'objet connexion n'est pas utilisable
    depuis une autre boucle/thread).
    """
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run_coro(self, coro, timeout=None):
        """Exécute `coro` sur la boucle SSH persistante et attend le résultat (bloquant)."""
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        return fut.result(timeout=timeout)


_ssh_loop = _SSHLoopThread()


def _run_ssh_task_in_background(session: ScanSession, coroutine_factory, timeout: int = 180):
    """Comme _run_scan_in_background, mais exécute sur la boucle SSH persistante
    (_ssh_loop) au lieu d'en créer une nouvelle — obligatoire pour réutiliser
    une connexion asyncssh déjà ouverte par kra ssh-connect."""
    def worker():
        try:
            result = _ssh_loop.run_coro(coroutine_factory(), timeout=timeout)
            session.finish(result=result)
        except Exception as e:
            session.log(f"[ERREUR] {e}", 'error')
            session.finish(error=e)

    t = threading.Thread(target=worker, daemon=True)
    t.start()

# ===== ROUTE PRINCIPALE =====
@app.route('/')
def index():
    """Sert l'interface utilisateur"""
    try:
        return render_template('index.html')
    except Exception as e:
        logger.error(f"Erreur rendu template: {e}")
        return f"<h1>Erreur</h1><p>{e}</p><p>Assurez-vous que le fichier templates/index.html existe</p>", 500

# ===== API TEST =====
@app.route('/api/test', methods=['GET'])
def api_test():
    """Test de connexion API"""
    from config.version import WOMA_VERSION
    return jsonify({
        "status": "ok",
        "message": "WOMA API is running",
        "version": WOMA_VERSION,
        "base_dir": str(BASE_DIR),
        "orchestrator_ready": orchestrator is not None,
        "scanners": {
            "port_scanner": port_scanner is not None,
            "service_detector": service_detector is not None,
            "technology_detector": technology_detector is not None
        }
    })

# ===== API SCAN GUI (ZENMAP) =====
async def _run_advanced_audit(target: str, host: str) -> list:
    """Lance les scanners d'audit avancé sur une cible URL et renvoie leurs
    constats (liste de dicts). Chaque scanner est isolé : l'échec de l'un
    n'interrompt pas les autres. Aucun ne nécessite de saisie supplémentaire
    (front, secrets, GraphQL, CORS, OpenAPI découvert, takeover de l'hôte).
    Les scanners qui exigent une saisie (JWT, IDOR) sont volontairement exclus."""
    findings = []

    def _collect(result):
        for v in (result or {}).get('vulnerabilities', []) or []:
            d = v.to_dict() if hasattr(v, 'to_dict') else v
            d.setdefault('source', 'audit avancé')
            findings.append(d)

    # 1) Front vulnérable (bibliothèques obsolètes, source maps, commentaires)
    try:
        from core.front_audit import FrontAuditor
        _collect(await FrontAuditor(config).audit(target))
    except Exception as e:
        logger.debug(f"[adv] front: {type(e).__name__}")
    # 2) Secrets exposés côté client
    try:
        from core.secret_scanner import SecretScanner
        _collect(await SecretScanner(config).scan(target))
    except Exception as e:
        logger.debug(f"[adv] secrets: {type(e).__name__}")
    # 3) GraphQL (découverte d'endpoint sur les chemins courants)
    try:
        from core.graphql_audit import GraphQLAuditor
        gql = await GraphQLAuditor(config).audit(target)
        if 'error' not in gql:
            _collect(gql)
    except Exception as e:
        logger.debug(f"[adv] graphql: {type(e).__name__}")
    # 4) CORS / exposition cloud
    try:
        from core.cors_cloud_audit import CorsCloudAuditor
        _collect(await CorsCloudAuditor(config).audit(target))
    except Exception as e:
        logger.debug(f"[adv] cors: {type(e).__name__}")
    # 5) OpenAPI/Swagger si un document est exposé à un chemin courant
    try:
        from core.openapi_audit import OpenAPIAuditor
        base = target.rstrip('/')
        for path in ('/openapi.json', '/swagger.json', '/api-docs', '/v2/api-docs', '/swagger/v1/swagger.json'):
            res = await OpenAPIAuditor(config).audit(base + path)
            if 'error' not in res and res.get('endpoints_count', 0) > 0:
                _collect(res)
                break
    except Exception as e:
        logger.debug(f"[adv] openapi: {type(e).__name__}")
    # 6) Prise de contrôle de sous-domaine (sur l'hôte lui-même)
    try:
        from core.takeover_scanner import TakeoverScanner
        _collect(await TakeoverScanner(config).scan([host]))
    except Exception as e:
        logger.debug(f"[adv] takeover: {type(e).__name__}")
    # 7) Pollution de prototype
    try:
        from core.proto_pollution import ProtoPollutionScanner
        _collect(await ProtoPollutionScanner(config).scan(target))
    except Exception as e:
        logger.debug(f"[adv] proto: {type(e).__name__}")
    # 8) Empoisonnement de cache
    try:
        from core.cache_poisoning import CachePoisoningScanner
        _collect(await CachePoisoningScanner(config).scan(target))
    except Exception as e:
        logger.debug(f"[adv] cache: {type(e).__name__}")
    # 9) Surface de désérialisation
    try:
        from core.deserialization import DeserializationScanner
        _collect(await DeserializationScanner(config).scan(target))
    except Exception as e:
        logger.debug(f"[adv] deser: {type(e).__name__}")
    # 10) Exposition excessive de données / mass assignment (lecture seule)
    try:
        from core.mass_assignment import MassAssignmentScanner
        res_ma = await MassAssignmentScanner(config).scan(target, write_probe=False)
        if 'error' not in res_ma:
            _collect(res_ma)
    except Exception as e:
        logger.debug(f"[adv] massassign: {type(e).__name__}")
    # 11) Clés SSH privées exposées via le web (détection, non intrusif)
    try:
        from core.ssh_key_hunter import SSHKeyHunter
        _collect(await SSHKeyHunter(config).hunt(target))
    except Exception as e:
        logger.debug(f"[adv] sshkeys: {type(e).__name__}")

    return findings


@app.route('/api/scan/gui', methods=['POST'])
async def api_scan_gui():
    """
    Scan pour l'interface Zenmap - Version complète avec vulnérabilités
    """
    data = request.json
    target = data.get('target')
    profile = data.get('profile', 'full')
    
    if not target:
        return jsonify({"error": "Target required"}), 400

    # Garde-fou anonymat : bloquer si l'IP réelle risque de fuiter
    _anon_block = _anonymity_gate()
    if _anon_block:
        return jsonify({"error": _anon_block, "anonymity_blocked": True}), 403

    # Extraire l'hôte
    from urllib.parse import urlparse
    parsed = urlparse(target)
    host = parsed.hostname or target.replace('http://', '').replace('https://', '').split('/')[0]
    
    logger.info(f"🔍 GUI Scan sur {host} (profil: {profile})")
    
    # INITIALISER les variables
    all_ports_scanned = []  # Tous les ports avec leur état
    open_ports = []         # Uniquement les ports ouverts
    vulnerabilities = []    # Toutes les vulnérabilités
    services_info = {}      # Informations des services
    technologies = []       # Technologies détectées
    
    # Définir les ports à scanner selon le profil
    if profile in ('quick', 'advanced'):
        # advanced : scan de ports léger (contexte) + audit avancé ci-dessous
        ports_to_scan = [21, 22, 23, 25, 53, 80, 443, 8080, 8443, 3306, 5432, 6379, 27017]
    elif profile == 'stealth':
        ports_to_scan = [21, 22, 23, 25, 80, 443, 8080, 8443]
    else:  # full ou aggressive
        ports_to_scan = list(range(1, 1001))  # 1-1000
    
    logger.info(f"  {len(ports_to_scan)} ports à scanner")
    
    # Scanner tous les ports avec asyncio
    semaphore = asyncio.Semaphore(50)  # 50 connexions simultanées
    
    async def scan_one_port(port):
        async with semaphore:
            return await _scan_single_port_with_details(host, port)
    
    tasks = [scan_one_port(port) for port in ports_to_scan]
    results = await asyncio.gather(*tasks)
    
    # Traiter les résultats
    for result in results:
        if result:
            all_ports_scanned.append(result)
            if result['state'] == 'open':
                open_ports.append(result)
                
                # Détection avancée pour les ports ouverts
                service_details = await _detect_service_details(host, result['port'])
                if service_details:
                    services_info[result['port']] = service_details
                    
                    # Générer des vulnérabilités basées sur le service
                    port_vulns = _check_port_vulnerabilities(result['port'], service_details, host)
                    vulnerabilities.extend(port_vulns)
    
    # Si des ports HTTP/HTTPS sont ouverts, faire une analyse web
    http_ports = [p for p in open_ports if p['port'] in [80, 443, 8080, 8443]]
    if http_ports:
        try:
            web_results = await _analyze_web_technologies(host, http_ports[0]['port'])
            technologies = web_results.get('technologies', [])
            vulnerabilities.extend(web_results.get('vulnerabilities', []))
        except Exception as e:
            logger.error(f"Erreur analyse web: {e}")
    
    # Statistiques des ports
    stats = {
        'total': len(all_ports_scanned),
        'open': len(open_ports),
        'closed': len([p for p in all_ports_scanned if p['state'] == 'closed']),
        'filtered': len([p for p in all_ports_scanned if p['state'] == 'filtered'])
    }
    
    # Statistiques des vulnérabilités
    vuln_stats = {
        'critical': len([v for v in vulnerabilities if v.get('severity') == 'critical']),
        'high': len([v for v in vulnerabilities if v.get('severity') == 'high']),
        'medium': len([v for v in vulnerabilities if v.get('severity') == 'medium']),
        'low': len([v for v in vulnerabilities if v.get('severity') == 'low']),
        'info': len([v for v in vulnerabilities if v.get('severity') == 'info'])
    }
    
    # Détection OS
    os_detected = await _detect_os(host)
    
    # Détection serveur web
    server_detected = await _detect_web_server(host)
    
    logger.info(f"✅ Scan de ports terminé: {stats['open']} ports ouverts, {len(vulnerabilities)} vulns réseau")

    # ── Enrichissement OWASP (profil "full" uniquement) ──
    # Le scan GUI "full" doit produire un rapport aussi complet que `kra run` :
    # on lance les 107 modules OWASP via le même engine et on fusionne les résultats.
    # Les profils quick/stealth restent rapides (scan de ports seul).
    if profile in ('full', 'aggressive') and orchestrator is not None and getattr(orchestrator, 'engine', None) is not None:
        try:
            logger.info("🔬 Lancement des 107 modules OWASP (scan complet GUI)...")
            eng_results = await orchestrator.engine.run_all(target, 'scan')
            module_vulns = eng_results.get('vulnerabilities', [])
            logger.info(f"  → {len(module_vulns)} vulnérabilités OWASP trouvées")
            vulnerabilities = vulnerabilities + module_vulns
            # Recalculer les statistiques sur l'ensemble fusionné
            def _sev(v):
                return str(v.get('severity', 'info')).replace('Severity.', '').lower().strip()
            vuln_stats = {
                'critical': len([v for v in vulnerabilities if _sev(v) == 'critical']),
                'high':     len([v for v in vulnerabilities if _sev(v) == 'high']),
                'medium':   len([v for v in vulnerabilities if _sev(v) == 'medium']),
                'low':      len([v for v in vulnerabilities if _sev(v) == 'low']),
                'info':     len([v for v in vulnerabilities if _sev(v) == 'info']),
            }
        except Exception as e:
            logger.error(f"Erreur enrichissement OWASP (GUI): {e}")

    # ── Enrichissement « Audit avancé » ──
    # Inclus dans « Scan Complet » (full/aggressive) ET dans le profil dédié
    # « advanced ». Lance les scanners d'audit avancé (front, secrets, GraphQL,
    # CORS, OpenAPI découvert, takeover) qui ne nécessitent pas de saisie.
    if profile in ('full', 'aggressive', 'advanced'):
        try:
            logger.info("🛡️ Lancement de l'audit avancé (GUI)...")
            adv_vulns = await _run_advanced_audit(target, host)
            logger.info(f"  → {len(adv_vulns)} constats d'audit avancé")
            vulnerabilities = vulnerabilities + adv_vulns
            def _sev2(v):
                return str(v.get('severity', 'info')).replace('Severity.', '').lower().strip()
            vuln_stats = {
                'critical': len([v for v in vulnerabilities if _sev2(v) == 'critical']),
                'high':     len([v for v in vulnerabilities if _sev2(v) == 'high']),
                'medium':   len([v for v in vulnerabilities if _sev2(v) == 'medium']),
                'low':      len([v for v in vulnerabilities if _sev2(v) == 'low']),
                'info':     len([v for v in vulnerabilities if _sev2(v) == 'info']),
            }
        except Exception as e:
            logger.error(f"Erreur enrichissement audit avancé (GUI): {e}")

    # Générer un rapport HTML pour qu'il apparaisse dans « Historique des Rapports »
    report_file = None
    if report_generator is not None:
        try:
            report_file = await report_generator.generate({
                'target': target,
                'vulnerabilities': vulnerabilities,
                'summary': vuln_stats,
                'open_ports': open_ports,
                'technologies': technologies,
            })
            logger.info(f"📄 Rapport GUI généré ({len(vulnerabilities)} vulns) : {report_file}")
        except Exception as e:
            logger.error(f"Erreur génération rapport GUI : {e}")

    # Auto-nettoyage OPSEC (efface loot/logs, garde le rapport ci-dessus)
    _run_auto_cleanup()

    return jsonify({
        'scan_id': datetime.now().timestamp(),
        'status': 'success',
        'target': host,
        'os': os_detected,
        'server': server_detected,
        'stats': stats,
        'all_ports': all_ports_scanned,      # TOUS les ports avec état
        'open_ports': open_ports,             # Uniquement les ouverts
        'vulnerabilities': vulnerabilities,   # Réseau + OWASP fusionnés
        'vuln_stats': vuln_stats,             # Statistiques par sévérité (fusionnées)
        'technologies': technologies,         # Technologies web détectées
        'services_info': services_info,       # Détails des services
        'report_file': (report_file.split('\\')[-1].split('/')[-1] if isinstance(report_file, str) else None),
        'duration': 0
    })


# ===== FONCTIONS AUXILIAIRES =====

async def _scan_single_port_with_details(host: str, port: int) -> Dict:
    """
    Scanne un port et retourne des détails complets
    """
    result = {
        'port': port,
        'protocol': 'tcp',
        'state': 'unknown',
        'service': None,
        'banner': None
    }
    
    try:
        # Tentative de connexion
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=3
        )
        
        # Port ouvert !
        result['state'] = 'open'
        result['service'] = _guess_service(port)
        
        # Essayer de récupérer une bannière
        try:
            # Envoyer une sonde selon le port
            probes = {
                21: b"\r\n",
                22: b"\r\n", 
                25: b"EHLO test\r\n",
                80: b"HEAD / HTTP/1.0\r\n\r\n",
                443: b"HEAD / HTTP/1.0\r\n\r\n",
                3306: b"\r\n",
                5432: b"\r\n"
            }
            
            probe = probes.get(port)
            if probe:
                writer.write(probe)
                await writer.drain()
            
            banner = await asyncio.wait_for(reader.read(512), timeout=2)
            result['banner'] = banner.decode('utf-8', errors='ignore').strip()[:200]
            
            # Extraire version si possible
            if result['banner']:
                version = _extract_version(result['banner'], result['service'])
                if version:
                    result['version'] = version
                    
        except:
            pass
        
        writer.close()
        await writer.wait_closed()
        
    except asyncio.TimeoutError:
        result['state'] = 'filtered'  # Timeout = probablement filtré
    except ConnectionRefusedError:
        result['state'] = 'closed'
    except Exception as e:
        result['state'] = 'error'
        result['error'] = str(e)
    
    return result


async def _detect_service_details(host: str, port: int) -> Optional[Dict]:
    """
    Détection approfondie d'un service
    """
    details = {
        'name': _guess_service(port),
        'version': None,
        'banner': None,
        'cpe': None
    }
    
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=3
        )
        
        # Sondes spécifiques
        probes = {
            21: b"USER anonymous\r\n",
            22: b"SSH-2.0-OpenSSH\r\n",
            80: b"GET / HTTP/1.0\r\n\r\n",
            443: b"GET / HTTP/1.0\r\n\r\n",
            3306: b"\r\n",
            5432: b"\r\n",
            6379: b"INFO\r\n"
        }
        
        probe = probes.get(port)
        if probe:
            writer.write(probe)
            await writer.drain()
        
        banner = await asyncio.wait_for(reader.read(1024), timeout=2)
        details['banner'] = banner.decode('utf-8', errors='ignore').strip()[:500]
        
        # Extraire version
        if details['banner']:
            details['version'] = _extract_version(details['banner'], details['name'])
        
        writer.close()
        await writer.wait_closed()
        
    except:
        pass
    
    return details


async def _analyze_web_technologies(host: str, port: int) -> Dict:
    """
    Analyse les technologies web
    """
    protocol = 'https' if port == 443 else 'http'
    url = f"{protocol}://{host}:{port}" if port not in [80, 443] else f"{protocol}://{host}"
    
    results = {
        'technologies': [],
        'vulnerabilities': []
    }
    
    try:
        import aiohttp
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                headers = resp.headers
                html = await resp.text()
                
                # Détection technologies
                techs = []
                
                # Serveur web
                server = headers.get('Server', '')
                if server:
                    techs.append({'name': 'Server', 'version': server, 'type': 'server'})
                    
                    # Vulnérabilités serveur
                    if 'nginx/1.18' in server:
                        results['vulnerabilities'].append({
                            'id': 'CVE-2021-23017',
                            'name': 'nginx Outdated Version',
                            'severity': 'medium',
                            'description': 'nginx version 1.18.0 has known vulnerabilities',
                            'remediation': 'Upgrade to nginx 1.20+',
                            'port': port
                        })
                
                # Détection CMS
                if 'wp-content' in html or 'wp-includes' in html:
                    techs.append({'name': 'WordPress', 'type': 'cms', 'confidence': 'high'})
                    results['vulnerabilities'].append({
                        'id': 'WP-SEC-001',
                        'name': 'WordPress Security Issues',
                        'severity': 'medium',
                        'description': 'WordPress detected - check for vulnerabilities',
                        'remediation': 'Keep WordPress core, plugins, and themes updated',
                        'port': port
                    })
                
                if 'Drupal' in html or 'drupal' in html:
                    techs.append({'name': 'Drupal', 'type': 'cms'})
                
                if 'Joomla' in html:
                    techs.append({'name': 'Joomla', 'type': 'cms'})
                
                # Frameworks JS
                if 'react' in html.lower():
                    techs.append({'name': 'React', 'type': 'frontend'})
                if 'angular' in html.lower():
                    techs.append({'name': 'Angular', 'type': 'frontend'})
                if 'vue' in html.lower():
                    techs.append({'name': 'Vue.js', 'type': 'frontend'})
                
                results['technologies'] = techs
                
    except Exception as e:
        logger.debug(f"Web analysis error: {e}")
    
    return results


async def _detect_os(host: str) -> str:
    """Détection OS basée sur TTL"""
    try:
        import subprocess
        result = subprocess.run(['ping', '-n', '1', '-w', '1000', host], 
                               capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            ttl_match = re.search(r'ttl=(\d+)', result.stdout.lower())
            if ttl_match:
                ttl = int(ttl_match.group(1))
                if ttl <= 64:
                    return "Linux/Unix"
                elif ttl <= 128:
                    return "Windows"
                elif ttl <= 255:
                    return "Network Device/Cisco"
    except:
        pass
    return "Inconnu"


async def _detect_web_server(host: str) -> str:
    """Détection du serveur web"""
    try:
        import aiohttp
        async with aiohttp.ClientSession() as session:
            async with session.get(f"http://{host}", timeout=aiohttp.ClientTimeout(total=3)) as resp:
                return resp.headers.get('Server', 'Inconnu')
    except:
        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.get(f"https://{host}", timeout=aiohttp.ClientTimeout(total=3)) as resp:
                    return resp.headers.get('Server', 'Inconnu')
        except:
            return "Inconnu"


def _guess_service(port: int) -> str:
    """Devine le service en fonction du port"""
    services = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
        53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
        135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
        445: "microsoft-ds", 993: "imaps", 995: "pop3s",
        1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
        5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
        9200: "elasticsearch", 27017: "mongodb"
    }
    return services.get(port, "unknown")


def _extract_version(banner: str, service: str) -> Optional[str]:
    """Extrait la version d'une bannière"""
    patterns = {
        'ssh': r'SSH-(\d+\.\d+)',
        'nginx': r'nginx/(\d+\.\d+\.\d+)',
        'apache': r'Apache/(\d+\.\d+\.\d+)',
        'mysql': r'mysql\s+(\d+\.\d+\.\d+)',
        'postgresql': r'PostgreSQL\s+(\d+\.\d+)'
    }
    
    pattern = patterns.get(service)
    if pattern and banner:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return match.group(1)
    
    return None


def _check_port_vulnerabilities(port: int, service_details: Dict, host: str = '') -> List[Dict]:
    """
    Vérifie les vulnérabilités connues pour un port
    """
    vulns = []

    # Vulnérabilités par port (avec score CVSS et solution)
    port_vulns = {
        21: {
            'name': 'FTP Anonymous Login',
            'severity': 'medium', 'cvss': 5.0,
            'description': 'Check if anonymous FTP login is allowed',
            'solution': "Désactiver la connexion anonyme FTP, exiger une authentification, préférer SFTP/FTPS."
        },
        22: {
            'name': 'Weak SSH Configuration',
            'severity': 'medium', 'cvss': 5.0,
            'description': 'Check SSH configuration for weak ciphers or protocols',
            'solution': "Désactiver SSHv1, n'autoriser que des algorithmes forts, désactiver le login root, utiliser des clés."
        },
        23: {
            'name': 'Telnet Insecure Protocol',
            'severity': 'high', 'cvss': 7.5,
            'description': 'Telnet transmits credentials in clear text',
            'solution': "Désactiver Telnet et le remplacer par SSH (chiffré)."
        },
        80: {
            'name': 'HTTP Without HTTPS',
            'severity': 'low', 'cvss': 3.1,
            'description': 'Site accessible over unencrypted HTTP',
            'solution': "Activer HTTPS (TLS 1.2+), rediriger 301 tout le trafic HTTP vers HTTPS, activer HSTS."
        },
        443: {
            'name': 'SSL/TLS Configuration',
            'severity': 'medium', 'cvss': 5.0,
            'description': 'Check SSL/TLS for weak protocols and ciphers',
            'solution': "Désactiver SSLv3/TLS1.0/1.1, n'utiliser que des suites de chiffrement fortes, certificat valide."
        },
        3306: {
            'name': 'MySQL Default Credentials',
            'severity': 'critical', 'cvss': 9.8,
            'description': 'Check for default MySQL credentials (root:root)',
            'solution': "Changer les identifiants par défaut, restreindre l'accès réseau, ne pas exposer le port publiquement."
        },
        6379: {
            'name': 'Redis Unauthenticated Access',
            'severity': 'high', 'cvss': 7.5,
            'description': 'Redis may be accessible without authentication',
            'solution': "Activer requirepass, lier Redis à localhost, restreindre par pare-feu."
        },
        27017: {
            'name': 'MongoDB Unauthenticated Access',
            'severity': 'high', 'cvss': 7.5,
            'description': 'MongoDB may be accessible without authentication',
            'solution': "Activer l'authentification, lier à localhost, restreindre l'accès réseau."
        }
    }

    if port in port_vulns:
        vuln = port_vulns[port].copy()
        vuln['id'] = f"PORT-{port}"
        vuln['port'] = port
        # Construire l'URL ciblée
        if host:
            scheme = 'https' if port in (443, 8443) else 'http'
            if port in (80, 443):
                vuln['url'] = f"{scheme}://{host}"
            else:
                vuln['url'] = f"{host}:{port}"
        vulns.append(vuln)
    
    # Vulnérabilités basées sur la version du service
    version = service_details.get('version')
    service_name = service_details.get('name')
    
    if service_name == 'nginx' and version:
        if version.startswith('1.18'):
            vulns.append({
                'id': 'CVE-2021-23017',
                'name': 'nginx Outdated Version',
                'severity': 'medium',
                'description': f'nginx version {version} has known vulnerabilities',
                'remediation': 'Upgrade to nginx 1.20.0 or later',
                'port': port
            })
    
    elif service_name == 'openssh' and version:
        if version.startswith('7.') or version.startswith('6.'):
            vulns.append({
                'id': 'CVE-2016-6210',
                'name': 'OpenSSH User Enumeration',
                'severity': 'low',
                'description': f'OpenSSH {version} may allow user enumeration',
                'remediation': 'Upgrade to OpenSSH 7.5 or later',
                'port': port
            })
    
    return vulns
# ===== API SCAN RUN (non-bloquant, retourne scan_id immédiatement) =====
@app.route('/api/scan/run', methods=['POST'])
def api_scan_run():
    """Lance un scan complet en arrière-plan et retourne un scan_id pour polling"""
    if orchestrator is None:
        return jsonify({"error": "Orchestrator not initialized"}), 500

    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "Target required"}), 400

    # Garde-fou anonymat : bloquer si l'IP réelle risque de fuiter
    _anon_block = _anonymity_gate()
    if _anon_block:
        return jsonify({"error": _anon_block, "anonymity_blocked": True}), 403

    from core.i18n import normalize_lang
    lang = normalize_lang(data.get('lang', 'fr'))
    run_cmd = f'run --lang={lang}'

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, target, 'run')

    with _sessions_lock:
        _scan_sessions[scan_id] = session

    session.log(f"[WOMA] Scan lance (ID: {scan_id})")
    session.log(f"[WOMA] Cible : {target}")
    session.log(f"[WOMA] Mode  : scan complet (107 modules OWASP)")
    session.log(f"[WOMA] Langue du rapport : {lang}")
    session.log("=" * 58)

    async def do_scan():
        result = await orchestrator.execute(run_cmd, target)
        _run_auto_cleanup(session)   # efface les données sensibles, garde le rapport
        return result

    _run_scan_in_background(session, do_scan)

    return jsonify({
        "scan_id": scan_id,
        "status": "started",
        "target": target,
        "message": "Scan lance — utilisez /api/scan/progress/" + scan_id + " pour la progression"
    })

# ===== API SCAN PROGRESS (polling) =====
@app.route('/api/scan/progress/<scan_id>', methods=['GET'])
def api_scan_progress(scan_id):
    """Retourne les nouvelles lignes de log depuis un index donné"""
    with _sessions_lock:
        session = _scan_sessions.get(scan_id)
    if not session:
        return jsonify({"error": "Scan inconnu"}), 404

    since = int(request.args.get('since', 0))
    new_lines = session.get_since(since)
    total = len(list(session.lines))

    return jsonify({
        "scan_id": scan_id,
        "done": session.done,
        "lines": new_lines,
        "total": total,
        "result": session.result if session.done else None,
        "error": session.error if session.done else None
    })

@app.route('/api/scan/family/<family>', methods=['POST'])
def api_scan_family(family):
    """Lance un module OWASP en arrière-plan et retourne un scan_id"""
    if orchestrator is None:
        return jsonify({"error": "Orchestrator not initialized"}), 500

    data = request.json or {}
    target = data.get('target', '')
    mode = data.get('mode', 'scan')
    options = data.get('options', [])

    if not target:
        return jsonify({"error": "Target required"}), 400

    cmd = family
    if mode == 'exploit':
        cmd += ' -e'
    elif mode == 'scan_exploit':
        cmd += ' -s -e'
    else:
        cmd += ' -s'
    for opt in options:
        if opt not in ['-s', '-e']:
            cmd += f' {opt}'

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, target, cmd)

    with _sessions_lock:
        _scan_sessions[scan_id] = session

    session.log(f"[WOMA] Module : {cmd}")
    session.log(f"[WOMA] Cible  : {target}")
    session.log("=" * 50)

    async def do_family():
        return await orchestrator.execute(cmd, target)

    _run_scan_in_background(session, do_family)

    return jsonify({
        "scan_id": scan_id,
        "status": "started",
        "target": target,
        "command": cmd
    })

# ===== API EXPLOITATION =====
@app.route('/api/exploit/sqli', methods=['POST'])
def api_exploit_sqli():
    """Lance une exploitation d'injection SQL en arrière-plan"""
    if exploit_engine is None:
        return jsonify({"error": "Moteur d'exploitation non initialisé"}), 500

    data = request.json or {}
    url = data.get('target', '')
    options = data.get('options', {})

    if not url:
        return jsonify({"error": "URL cible requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, url, 'sqli')
    with _sessions_lock:
        _scan_sessions[scan_id] = session

    session.log("[WOMA] EXPLOITATION — Injection SQL")
    session.log(f"[WOMA] Cible : {url}")
    session.log("[!] Usage autorisé uniquement (pentest/CTF/votre infrastructure)")
    session.log("=" * 50)

    async def do_exploit():
        return await exploit_engine.run_sqli(url, options)

    _run_scan_in_background(session, do_exploit)
    return jsonify({"scan_id": scan_id, "status": "started", "target": url})


@app.route('/api/exploit/port', methods=['POST'])
def api_exploit_port():
    """Lance une exploitation/sonde de service sur un port en arrière-plan"""
    if exploit_engine is None:
        return jsonify({"error": "Moteur d'exploitation non initialisé"}), 500

    data = request.json or {}
    target = data.get('target', '')
    port = data.get('port')
    options = data.get('options', {})

    if not target or not port:
        return jsonify({"error": "Cible et port requis"}), 400

    from urllib.parse import urlparse as _up
    parsed = _up(target if '://' in target else 'http://' + target)
    host = parsed.hostname or target

    try:
        port = int(port)
    except (ValueError, TypeError):
        return jsonify({"error": "Port invalide"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, f"{host}:{port}", 'port-exploit')
    with _sessions_lock:
        _scan_sessions[scan_id] = session

    session.log(f"[WOMA] EXPLOITATION — Service {host}:{port}")
    session.log("[!] Usage autorisé uniquement")
    session.log("=" * 50)

    async def do_exploit():
        return await exploit_engine.run_port(host, port, options)

    _run_scan_in_background(session, do_exploit)
    return jsonify({"scan_id": scan_id, "status": "started", "target": f"{host}:{port}"})


@app.route('/api/repertory', methods=['POST'])
def api_repertory():
    """Cartographie l'architecture complète d'un site (dossiers + fichiers)"""
    if mapper_engine is None:
        return jsonify({"error": "Moteur de cartographie non initialisé"}), 500

    data = request.json or {}
    url = data.get('target', '')
    options = data.get('options', {})

    if not url:
        return jsonify({"error": "URL cible requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, url, 'repertory')
    with _sessions_lock:
        _scan_sessions[scan_id] = session

    is_local = bool(options.get('local'))
    session.log("[WOMA] CARTOGRAPHIE " + ("LOCALE (white-box)" if is_local else "— Architecture du site"))
    session.log(f"[WOMA] Cible : {url}")
    session.log("=" * 50)

    async def do_map():
        if is_local:
            return await mapper_engine.run_local(url, options)
        return await mapper_engine.run(url, options)

    _run_scan_in_background(session, do_map)
    return jsonify({"scan_id": scan_id, "status": "started", "target": url})


@app.route('/api/file-inspect', methods=['POST'])
def api_file_inspect():
    """Audit ciblé d'UN fichier précis : permissions HTTP (-p) et/ou vulnérabilités rapides (-s)"""
    if inspector_engine is None:
        return jsonify({"error": "Moteur d'audit non initialisé"}), 500

    data = request.json or {}
    url = data.get('target', '')
    options = data.get('options', {})
    if not url:
        return jsonify({"error": "URL de fichier requise"}), 400

    _anon_block = _anonymity_gate()
    if _anon_block:
        return jsonify({"error": _anon_block, "anonymity_blocked": True}), 403

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, url, 'file')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log("[WOMA] AUDIT FICHIER")
    session.log(f"[WOMA] Cible : {url}")
    session.log("=" * 50)

    async def do_inspect():
        return await inspector_engine.run_file(url, options)

    _run_scan_in_background(session, do_inspect)
    return jsonify({"scan_id": scan_id, "status": "started", "target": url})


@app.route('/api/doss-inspect', methods=['POST'])
def api_doss_inspect():
    """Audit ciblé d'UN dossier précis : permissions HTTP (-p) et/ou vulnérabilités rapides (-s),
    dossier lui-même + ses fichiers/sous-dossiers directs (1 niveau)"""
    if inspector_engine is None:
        return jsonify({"error": "Moteur d'audit non initialisé"}), 500

    data = request.json or {}
    url = data.get('target', '')
    options = data.get('options', {})
    if not url:
        return jsonify({"error": "URL de dossier requise"}), 400

    _anon_block = _anonymity_gate()
    if _anon_block:
        return jsonify({"error": _anon_block, "anonymity_blocked": True}), 403

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, url, 'doss')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log("[WOMA] AUDIT DOSSIER")
    session.log(f"[WOMA] Cible : {url}")
    session.log("=" * 50)

    async def do_inspect():
        return await inspector_engine.run_folder(url, options)

    _run_scan_in_background(session, do_inspect)
    return jsonify({"scan_id": scan_id, "status": "started", "target": url})


@app.route('/api/file-dotfiles', methods=['POST'])
def api_file_dotfiles():
    """`kra file point` / `kra doss point` — découvre les fichiers/dossiers cachés
    (.env, .git/, .htaccess...) à partir d'une URL de base et affiche le contenu
    complet de ceux trouvés."""
    if inspector_engine is None:
        return jsonify({"error": "Moteur d'audit non initialisé"}), 500

    data = request.json or {}
    url = data.get('target', '')
    if not url:
        return jsonify({"error": "URL de base requise"}), 400

    _anon_block = _anonymity_gate()
    if _anon_block:
        return jsonify({"error": _anon_block, "anonymity_blocked": True}), 403

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, url, 'file-point')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log("[WOMA] RECHERCHE DE FICHIERS/DOSSIERS CACHÉS (point)")
    session.log(f"[WOMA] Cible : {url}")
    session.log("=" * 50)

    async def do_scan():
        return await inspector_engine.run_dotfiles(url)

    _run_scan_in_background(session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": url})


def _parse_ssh_target(target: str):
    """Parse 'user@host[:port]' -> (host, port, username). Lève ValueError si invalide.
    Tolère un schéma/chemin accidentellement collé après l'hôte (ex:
    'user@https://cible.com/') via normalize_host_port — cf. son docstring."""
    from core.ssh_client import normalize_host_port
    if '@' not in target:
        raise ValueError("Format attendu : utilisateur@hôte[:port]")
    username, hostport = target.split('@', 1)
    host, port = normalize_host_port(hostport)
    port = port or 22
    if not username or not host:
        raise ValueError("Utilisateur et hôte requis")
    return host, port, username


@app.route('/api/ssh/connect', methods=['POST'])
def api_ssh_connect():
    """Ouvre une session SSH (audit white-box). Identifiants jamais écrits sur disque —
    reçus une seule fois pour établir la connexion, conservés en mémoire process
    (objet connexion asyncssh) jusqu'à /api/ssh/disconnect."""
    if SSHAuditSession is None:
        return jsonify({"error": "Module SSH non disponible (asyncssh non installé)"}), 500

    data = request.json or {}
    target = data.get('target', '')
    auth = data.get('auth', {})
    try:
        host, port, username = _parse_ssh_target(target)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    password = auth.get('password') or None
    key_path = auth.get('key_path') or None
    passphrase = auth.get('passphrase') or None
    if not password and not key_path:
        return jsonify({"error": "Mot de passe ou chemin de clé privée requis"}), 400

    # Jeton fort (192 bits), PAS le uuid4()[:8] (32 bits) utilisé pour les scan_id :
    # un ssh_id compromis/deviné donne un accès LIVE et rejouable à un serveur déjà
    # authentifié (contrairement à un scan_id qui n'expose que des résultats déjà
    # produits) — mérite une protection nettement plus forte contre le brute-force,
    # d'autant que Flask écoute sur 0.0.0.0 avec CORS ouvert et aucune authentification.
    ssh_id = secrets.token_hex(24)
    session = SSHAuditSession(ssh_id)
    try:
        info = _ssh_loop.run_coro(
            session.connect(host, port, username, password=password,
                             key_path=key_path, passphrase=passphrase),
            timeout=25,
        )
    except Exception as e:
        # Ne jamais journaliser `password`/`passphrase` : seul le message d'erreur
        # (ne contenant aucun secret par construction dans core/ssh_client.py) est renvoyé.
        return jsonify({"error": str(e)}), 502

    with _ssh_sessions_lock:
        _ssh_sessions[ssh_id] = session

    logger.info(f"🔐 Session SSH ouverte : {username}@{host}:{port} (id={ssh_id})")
    return jsonify({"ssh_id": ssh_id, **info})


@app.route('/api/ssh/disconnect', methods=['POST'])
def api_ssh_disconnect():
    """Ferme une session SSH et efface les identifiants de la mémoire process."""
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    with _ssh_sessions_lock:
        session = _ssh_sessions.pop(ssh_id, None)
    if session is None:
        return jsonify({"error": "Session SSH inconnue"}), 404
    try:
        _ssh_loop.run_coro(session.close(), timeout=10)
    except Exception as e:
        logger.warning(f"Erreur fermeture SSH {ssh_id}: {e}")
    return jsonify({"status": "disconnected"})


# Une session SSH oubliée ouverte reste sinon exploitable indéfiniment par
# quiconque obtiendrait le ssh_id — expiration automatique par inactivité.
SSH_IDLE_TIMEOUT = 20 * 60  # 20 minutes


def _get_ssh_session(ssh_id: str):
    with _ssh_sessions_lock:
        session = _ssh_sessions.get(ssh_id)
        if session is None:
            return None
        if time.time() - session.last_used > SSH_IDLE_TIMEOUT:
            del _ssh_sessions[ssh_id]
            expired = session
        else:
            session.last_used = time.time()
            return session
    # Fermeture hors du lock (I/O réseau) — session déjà retirée du registre.
    try:
        _ssh_loop.run_coro(expired.close(), timeout=10)
    except Exception as e:
        logger.warning(f"Erreur fermeture SSH expirée {ssh_id}: {e}")
    return None


@app.route('/api/ssh/repertory', methods=['POST'])
def api_ssh_repertory():
    """Cartographie RÉELLE (via SFTP) d'un chemin distant : arborescence + permissions Unix."""
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    path = data.get('path', '')
    session = _get_ssh_session(ssh_id)
    if session is None:
        return jsonify({"error": "Session SSH inconnue ou fermée — utilisez kra ssh-connect d'abord"}), 404
    if not path:
        return jsonify({"error": "Chemin distant requis"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, path, 'ssh-repertory')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] CARTOGRAPHIE SSH (white-box réel)")
    scan_session.log(f"[WOMA] Chemin : {path}")
    scan_session.log("=" * 50)

    _run_ssh_task_in_background(scan_session, lambda: session.list_tree(path))
    return jsonify({"scan_id": scan_id, "status": "started", "target": path})


@app.route('/api/ssh/file', methods=['POST'])
def api_ssh_file():
    """Permissions Unix réelles + analyse du vrai code source d'un fichier distant (via SFTP)."""
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    path = data.get('path', '')
    options = data.get('options', {})
    session = _get_ssh_session(ssh_id)
    if session is None:
        return jsonify({"error": "Session SSH inconnue ou fermée — utilisez kra ssh-connect d'abord"}), 404
    if not path:
        return jsonify({"error": "Chemin de fichier distant requis"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, path, 'ssh-file')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] AUDIT FICHIER SSH (white-box réel)")
    scan_session.log(f"[WOMA] Chemin : {path}")
    scan_session.log("=" * 50)

    want_perm = bool(options.get('perm'))
    want_vuln = bool(options.get('vuln'))
    _run_ssh_task_in_background(scan_session, lambda: session.inspect_file(path, want_perm, want_vuln))
    return jsonify({"scan_id": scan_id, "status": "started", "target": path})


# Dossier LOCAL (machine de l'opérateur) où sont stockées les sauvegardes
# automatiques prises avant chaque écriture via `kra ssh-file -e` — jamais
# sur la cible, jamais optionnel (voir core/ssh_client.py::write_file).
_SSH_EDIT_BACKUP_DIR = Path(config.get('paths', {}).get('output', 'output')) / 'ssh_backups'


@app.route('/api/ssh/file-content', methods=['POST'])
def api_ssh_file_content():
    """Lit le contenu brut d'un fichier distant via SFTP (affichage avant édition,
    kra ssh-file -e). Requête synchrone (comme /api/ssh/connect) — une simple
    lecture est rapide, pas besoin du polling scan_id/progress."""
    if SSHAuditSession is None:
        return jsonify({"error": "Module SSH non disponible"}), 500
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    path = data.get('path', '')
    session = _get_ssh_session(ssh_id)
    if session is None:
        return jsonify({"error": "Session SSH inconnue ou fermée — utilisez kra ssh-connect d'abord"}), 404
    if not path:
        return jsonify({"error": "Chemin de fichier distant requis"}), 400
    try:
        result = _ssh_loop.run_coro(session.read_file(path), timeout=20)
    except Exception as e:
        return jsonify({"error": str(e)}), 502
    return jsonify(result)


@app.route('/api/ssh/file-edit', methods=['POST'])
def api_ssh_file_edit():
    """`kra ssh-file -e` — ÉCRIT le nouveau contenu sur la cible via SFTP, après
    avoir TOUJOURS sauvegardé le contenu actuel en local (jamais optionnel).
    Seule fonctionnalité d'écriture de tout WOMA — voir core/ssh_client.py
    pour le raisonnement de sécurité complet."""
    if SSHAuditSession is None:
        return jsonify({"error": "Module SSH non disponible"}), 500
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    path = data.get('path', '')
    content = data.get('content', '')
    session = _get_ssh_session(ssh_id)
    if session is None:
        return jsonify({"error": "Session SSH inconnue ou fermée — utilisez kra ssh-connect d'abord"}), 404
    if not path:
        return jsonify({"error": "Chemin de fichier distant requis"}), 400
    try:
        result = _ssh_loop.run_coro(
            session.write_file(path, content, str(_SSH_EDIT_BACKUP_DIR)), timeout=30)
    except Exception as e:
        return jsonify({"error": str(e)}), 502
    logger.info(f"✏️ kra ssh-file -e : {session.username}@{session.host}:{path} "
                f"({'OK' if result.get('success') else 'ÉCHEC'})")
    return jsonify(result)


@app.route('/api/ssh/file-restore', methods=['POST'])
def api_ssh_file_restore():
    """Restaure un fichier distant à partir d'une sauvegarde locale prise par
    /api/ssh/file-edit (kra ssh-file-restore)."""
    if SSHAuditSession is None:
        return jsonify({"error": "Module SSH non disponible"}), 500
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    path = data.get('path', '')
    backup_path = data.get('backup_path', '')
    session = _get_ssh_session(ssh_id)
    if session is None:
        return jsonify({"error": "Session SSH inconnue ou fermée — utilisez kra ssh-connect d'abord"}), 404
    if not path or not backup_path:
        return jsonify({"error": "Chemin distant et chemin de sauvegarde requis"}), 400
    try:
        result = _ssh_loop.run_coro(session.restore_file(path, backup_path), timeout=30)
    except Exception as e:
        return jsonify({"error": str(e)}), 502
    return jsonify(result)


@app.route('/api/ssh/sysinfo', methods=['POST'])
def api_ssh_sysinfo():
    """Audit système distant : OS, services actifs, ports en écoute, cron, droits sudo
    (commandes fixes en lecture seule, aucune interpolation d'entrée opérateur)."""
    data = request.json or {}
    ssh_id = data.get('ssh_id', '')
    session = _get_ssh_session(ssh_id)
    if session is None:
        return jsonify({"error": "Session SSH inconnue ou fermée — utilisez kra ssh-connect d'abord"}), 404

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, f"{session.username}@{session.host}", 'ssh-sysinfo')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] AUDIT SYSTÈME SSH")
    scan_session.log("=" * 50)

    _run_ssh_task_in_background(scan_session, lambda: session.run_sysinfo())
    return jsonify({"scan_id": scan_id, "status": "started"})


@app.route('/api/ssh/scan', methods=['POST'])
def api_ssh_scan():
    """`kra ssh-scan` — détecte l'exposition/les faiblesses d'un service SSH SANS
    identifiant (aucune session préalable requise, contrairement à /api/ssh/connect).
    Ne soumet JAMAIS de mot de passe : chaque finding porte une commande de
    vérification manuelle. Suivi via /api/scan/progress/<id>."""
    if SSHAuditSession is None:
        return jsonify({"error": "Module SSH non disponible (asyncssh non installé)"}), 500

    data = request.json or {}
    target = data.get('target', '')
    options = data.get('options', {})
    if not target:
        return jsonify({"error": "Hôte requis"}), 400

    # Extrait host/port de `target` d'abord (tolère un schéma/chemin collé par
    # erreur, ex: "https://cible.com/" — cf. normalize_host_port) — sinon si
    # options.ports est AUSSI fourni, `host` garderait des scories et la
    # résolution DNS échouerait.
    from core.ssh_client import normalize_host_port
    host, target_port = normalize_host_port(target)
    if not host:
        return jsonify({"error": f"Hôte invalide : {target}"}), 400

    # Port(s) explicite(s) (via target="host:port" ou options.ports) : on sonde
    # exactement ça. Sinon (usage par défaut, ex: `kra ssh-scan cible.com`) :
    # `ports=None` déclenche la RECHERCHE de tous les accès SSH actifs dans
    # SSHExposureScanner.scan() — c'est l'objectif de la commande : trouver
    # tous les accès exposés, pas seulement vérifier un port déjà connu.
    ports = options.get('ports')
    if ports:
        try:
            ports = [int(p) for p in ports]
        except (TypeError, ValueError):
            return jsonify({"error": "Liste de ports invalide"}), 400
    elif target_port is not None:
        ports = [target_port]
    else:
        ports = None
    port_range = str(options.get('port_range', '1-1000'))

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, host, 'ssh-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] AUDIT D'EXPOSITION SSH (credential-free)")
    if ports:
        scan_session.log(f"[WOMA] Cible : {host}  Port(s) : {', '.join(map(str, ports))}")
    else:
        scan_session.log(f"[WOMA] Cible : {host}  — recherche de tous les accès SSH actifs ({port_range} + ports alternatifs courants)")
    scan_session.log("=" * 50)

    from core.ssh_client import SSHExposureScanner

    async def do_scan():
        scanner = SSHExposureScanner()
        return await scanner.scan(host, ports, port_range=port_range)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": host})


@app.route('/api/panel-scan', methods=['POST'])
def api_panel_scan():
    """`kra panel-scan` — détecte cPanel/WHM/Webmail exposés + indices d'hébergement
    Hostinger (hPanel), SANS identifiant. Suivi via /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "Hôte requis"}), 400

    from core.ssh_client import normalize_host_port
    host, _ = normalize_host_port(target)   # tolère une URL complète collée par erreur
    if not host:
        return jsonify({"error": f"Hôte invalide : {target}"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, host, 'panel-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] DÉTECTION PANNEAUX D'ADMINISTRATION (credential-free)")
    scan_session.log(f"[WOMA] Cible : {host}")
    scan_session.log("=" * 50)

    from core.panel_scanner import PanelScanner

    async def do_scan():
        scanner = PanelScanner()
        return await scanner.scan(host)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": host})


@app.route('/api/service-scan', methods=['POST'])
def api_service_scan():
    """`kra service-scan` — recherche FTP/MySQL/PostgreSQL/Redis/MongoDB/SMB/Telnet
    exposés, SANS identifiant (aucune tentative de mot de passe). Suivi via
    /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    options = data.get('options', {})
    if not target:
        return jsonify({"error": "Hôte requis"}), 400

    from core.ssh_client import normalize_host_port
    host, target_port = normalize_host_port(target)
    if not host:
        return jsonify({"error": f"Hôte invalide : {target}"}), 400

    ports = options.get('ports')
    if ports:
        try:
            ports = [int(p) for p in ports]
        except (TypeError, ValueError):
            return jsonify({"error": "Liste de ports invalide"}), 400
    elif target_port is not None:
        ports = [target_port]
    else:
        ports = None

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, host, 'service-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] AUDIT SERVICES EXPOSÉS (credential-free)")
    scan_session.log(f"[WOMA] Cible : {host}")
    scan_session.log("=" * 50)

    from core.service_scanner import ServiceExposureScanner

    async def do_scan():
        scanner = ServiceExposureScanner()
        return await scanner.scan(host, ports)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": host})


@app.route('/api/lan-discover', methods=['POST'])
def api_lan_discover():
    """`kra lan` — cartographie passive du réseau local (IP/MAC/fabricant des
    machines actives). Uniquement des connexions TCP + lecture de la table
    ARP du système — aucun paquet ARP forgé. Opère sur le réseau local
    (couche 2/3) : ne traverse jamais le proxy Tor (non applicable au LAN),
    donc pas de _anonymity_gate ici. Suivi via /api/scan/progress/<id>."""
    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, 'réseau local', 'lan-discover')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] DÉCOUVERTE RÉSEAU LOCAL (LAN)")
    scan_session.log("[WOMA] Portée : couche locale uniquement — ne transite jamais par le proxy Tor.")
    scan_session.log("=" * 50)

    from core.lan_scanner import LANDiscovery

    async def do_scan():
        discovery = LANDiscovery()
        return await discovery.discover(progress_cb=scan_session.log)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": "lan"})


@app.route('/api/lan-scan', methods=['POST'])
def api_lan_scan():
    """`kra lan-scan <ip>` — scan de ports + détection de service sur une
    machine du réseau local (typiquement une IP révélée par `kra lan`).
    Réutilise le PortScanner/ServiceDetector existants (aucun nouveau
    scanner). Suivi via /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "IP/hôte cible requis"}), 400
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return jsonify({"error": f"« {target} » n'est pas une adresse IP valide."}), 400

    if port_scanner is None:
        return jsonify({"error": "PortScanner non disponible"}), 500

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, target, 'lan-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] SCAN DE PORTS/SERVICES — MACHINE DU RÉSEAU LOCAL")
    scan_session.log(f"[WOMA] Cible : {target}")
    scan_session.log("=" * 50)

    async def do_scan():
        port_result = await port_scanner.scan(target, ports="1-1000")
        ports_data = port_scanner.to_dict(port_result)
        if service_detector and ports_data.get('ports'):
            for p in ports_data['ports']:
                try:
                    svc = await service_detector.detect_service(target, p['port'])
                    if svc:
                        p['service'] = svc.name or p.get('service')
                        p['version'] = svc.version
                        p['banner'] = svc.banner
                except Exception:
                    pass
        return ports_data

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": target})


_mirror_manager = None
def _get_mirror_manager():
    global _mirror_manager
    if _mirror_manager is None:
        from core.mirror_agent import MirrorManager
        _mirror_manager = MirrorManager()
    return _mirror_manager


@app.route('/api/mirror/devices', methods=['GET'])
def api_mirror_devices():
    """`kra devices` — liste les appareils Android reliés/appairés (ADB).
    Réponse synchrone (pas de ScanSession — appel `adb devices -l` direct,
    quelques centaines de ms)."""
    from core.mirror_agent import list_devices
    try:
        devices = asyncio.run(list_devices())
        return jsonify({'devices': devices})
    except RuntimeError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f"Erreur adb : {e}"}), 500


@app.route('/api/mirror/start', methods=['POST'])
def api_mirror_start():
    """`kra mirror <serial>` — lance scrcpy (fenêtre native) pour miroir
    d'écran + input + audio de l'appareil Android donné. Réponse synchrone :
    on ne fait que démarrer le process, jamais attendre sa fermeture."""
    data = request.json or {}
    serial = data.get('serial', '')
    audio = data.get('audio', True)
    try:
        result = _get_mirror_manager().start(serial, audio=bool(audio))
        return jsonify(result)
    except (ValueError, RuntimeError) as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/mirror/stop', methods=['POST'])
def api_mirror_stop():
    """`kra mirror-stop <serial>` — ferme la session scrcpy suivie pour cet
    appareil."""
    data = request.json or {}
    serial = data.get('serial', '')
    try:
        result = _get_mirror_manager().stop(serial)
        return jsonify(result)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/mirror/status', methods=['GET'])
def api_mirror_status():
    """`kra mirror-status` — sessions scrcpy actuellement suivies par WOMA."""
    return jsonify({'sessions': _get_mirror_manager().status()})


@app.route('/api/database', methods=['POST'])
def api_database():
    """`kra database <url>` — identifie le type de SGBD (uniquement via
    signature d'erreur précise) + infos (panneaux d'admin exposés, ports
    SGBD joignables). Aucun test de vulnérabilité ici (voir /api/data-vuln)."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "URL cible requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, target, 'database')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] IDENTIFICATION DE BASE DE DONNÉES")
    scan_session.log(f"[WOMA] Cible : {target}")
    scan_session.log("[!] Sonde non destructive uniquement — aucune extraction de données")
    scan_session.log("=" * 50)

    from core.database_recon import scan_database_info
    from core.secure_http_client import SecureHTTPClient

    async def do_scan():
        client = SecureHTTPClient(config)
        try:
            return await scan_database_info(target, client, progress_cb=scan_session.log)
        finally:
            await client.close()

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": target})


@app.route('/api/data-vuln', methods=['POST'])
def api_data_vuln():
    """`kra data-vuln <url>` — recherche de vulnérabilités d'injection SQL
    (error-based, booléen calibré, temporel confirmé par répétition).
    Ne dumpe AUCUNE donnée réelle — voir /api/exploit/sqli pour l'exploitation
    complète une fois la vulnérabilité confirmée ici."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "URL cible requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, target, 'data-vuln')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] RECHERCHE DE VULNÉRABILITÉ — INJECTION SQL")
    scan_session.log(f"[WOMA] Cible : {target}")
    scan_session.log("[!] Test temporel inclus (délais de quelques secondes par paramètre)")
    scan_session.log("=" * 50)

    from core.database_recon import scan_database_vulnerabilities
    from core.secure_http_client import SecureHTTPClient

    async def do_scan():
        client = SecureHTTPClient(config)
        try:
            return await scan_database_vulnerabilities(target, client, progress_cb=scan_session.log)
        finally:
            await client.close()

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": target})


@app.route('/api/img-scan', methods=['POST'])
def api_img_scan():
    """`kra img-scan <url>` — télécharge une image et en extrait toutes les
    métadonnées EXIF/GPS embarquées (core/image_forensics.py). Suivi via
    /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "URL d'image requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, target, 'img-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] ANALYSE FORENSIQUE D'IMAGE (EXIF/GPS)")
    scan_session.log(f"[WOMA] Cible : {target}")
    scan_session.log("=" * 50)

    from core.image_forensics import analyze
    from core.secure_http_client import SecureHTTPClient

    async def do_scan():
        client = SecureHTTPClient(config)
        try:
            return await analyze(target, client, progress_cb=scan_session.log)
        finally:
            await client.close()

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": target})


_LAN_RECEIVED_DIR = OUTPUT_DIR / 'lan_transfers' / 'received'
_LAN_RECEIVED_DIR.mkdir(parents=True, exist_ok=True)


@app.route('/api/lan-transfer/receive', methods=['POST'])
def api_lan_transfer_receive():
    """Point de dépôt pour `kra send` lancé depuis un AUTRE poste WOMA.
    Protégé par le même Basic Auth que toute l'interface (_require_auth,
    avant même d'atteindre cette fonction) : seul un opérateur connaissant
    déjà les identifiants WOMA de CET appareil peut y déposer un fichier —
    c'est la barrière de consentement, pas un appairage séparé à maintenir.
    SHA-256 recalculé et comparé à celui annoncé par l'émetteur ; tout écart
    rejette le fichier (fichier corrompu en transit)."""
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify({'error': 'Aucun fichier reçu'}), 400

    claimed_sha256 = (request.form.get('sha256') or '').strip().lower()
    safe_name = secure_filename(f.filename) or 'fichier_recu'
    dest = _LAN_RECEIVED_DIR / safe_name
    base, ext = os.path.splitext(safe_name)
    i = 1
    while dest.exists():
        dest = _LAN_RECEIVED_DIR / f"{base}_{i}{ext}"
        i += 1

    f.save(str(dest))

    import hashlib
    h = hashlib.sha256()
    with open(dest, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            h.update(chunk)
    actual_sha256 = h.hexdigest()

    if claimed_sha256 and claimed_sha256 != actual_sha256:
        dest.unlink(missing_ok=True)
        return jsonify({'error': "Intégrité compromise en transit (SHA-256 ne correspond pas) — fichier rejeté."}), 400

    logger.info(f"[LAN-TRANSFER] Fichier reçu : {dest.name} ({dest.stat().st_size} octets) depuis {request.remote_addr}")
    return jsonify({'saved_as': dest.name, 'size': dest.stat().st_size, 'sha256': actual_sha256})


@app.route('/api/lan-transfer/received', methods=['GET'])
def api_lan_transfer_received():
    """`kra received` — liste les fichiers déjà reçus sur CETTE instance WOMA."""
    items = []
    for p in sorted(_LAN_RECEIVED_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_file():
            items.append({'name': p.name, 'size': p.stat().st_size, 'received_at': p.stat().st_mtime})
    return jsonify({'files': items, 'dir': str(_LAN_RECEIVED_DIR)})


@app.route('/api/lan-transfer/send', methods=['POST'])
def api_lan_transfer_send():
    """`kra send <hôte[:port]> <chemin-local>` — pousse un fichier de CETTE
    machine (celle qui exécute WOMA) vers une autre instance WOMA. Nécessite
    les identifiants WOMA de la machine cible (fournis par l'opérateur dans
    le terminal, jamais stockés). Suivi via /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    path = data.get('path', '')
    username = data.get('username', '')
    password = data.get('password', '')
    if not target or not path:
        return jsonify({'error': 'Hôte cible et chemin local requis'}), 400
    if not username or not password:
        return jsonify({'error': "Identifiants WOMA de l'appareil distant requis"}), 400

    from core.ssh_client import normalize_host_port
    host, port = normalize_host_port(target)
    if not host:
        return jsonify({'error': f"Hôte invalide : {target}"}), 400
    port = port or 5000

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, f"{host}:{port}", 'lan-send')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] ENVOI DE FICHIER — RÉSEAU LOCAL")
    scan_session.log(f"[WOMA] Cible : {host}:{port}   Fichier : {path}")
    scan_session.log("=" * 50)

    from core.lan_transfer import send_file

    async def do_scan():
        return await send_file(host, port, path, username, password, progress_cb=scan_session.log)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": f"{host}:{port}"})


_SNIFF_DIR = OUTPUT_DIR / 'captures'


@app.route('/api/sniff/interfaces', methods=['GET'])
def api_sniff_interfaces():
    """`kra sniff-interfaces` — liste les interfaces capturables via tshark.
    Réponse synchrone (appel `tshark -D`, quelques centaines de ms)."""
    from core.sniffer import list_interfaces
    try:
        interfaces = asyncio.run(list_interfaces())
        return jsonify({'interfaces': interfaces})
    except RuntimeError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f"Erreur tshark : {e}"}), 500


@app.route('/api/sniff/start', methods=['POST'])
def api_sniff_start():
    """`kra sniff <interface>` — capture bornée (durée/nb paquets max non
    contournables) via tshark, résumé en-têtes uniquement (jamais le contenu
    applicatif complet). Suivi via /api/scan/progress/<id>."""
    data = request.json or {}
    interface = data.get('interface', '')
    duration = data.get('duration', 30)
    count = data.get('count', 200)
    bpf_filter = data.get('filter')

    if not interface:
        return jsonify({'error': "Interface requise (voir : kra sniff-interfaces)"}), 400

    from core.sniffer import validate_bpf_filter
    try:
        bpf_filter = validate_bpf_filter(bpf_filter)
        duration = int(duration)
        count = int(count)
    except (ValueError, TypeError) as e:
        return jsonify({'error': str(e)}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, interface, 'sniff')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] CAPTURE DE PAQUETS (tshark)")
    scan_session.log(f"[WOMA] Interface : {interface}   Durée max : {duration}s   Paquets max : {count}")
    if bpf_filter:
        scan_session.log(f"[WOMA] Filtre BPF : {bpf_filter}")
    scan_session.log("=" * 50)

    from core.sniffer import capture

    async def do_scan():
        return await capture(interface, _SNIFF_DIR, duration=duration, packet_count=count,
                              bpf_filter=bpf_filter, progress_cb=scan_session.log)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": interface})


@app.route('/api/sniff/list', methods=['GET'])
def api_sniff_list():
    """`kra sniff-list` — captures .pcapng déjà réalisées sur cette instance."""
    from core.sniffer import list_captures
    return jsonify({'captures': list_captures(_SNIFF_DIR), 'dir': str(_SNIFF_DIR)})


@app.route('/api/sniff/file/<path:filename>', methods=['GET'])
def api_sniff_file(filename):
    """Télécharge un fichier .pcapng capturé — pour inspection complète dans
    Wireshark (le résumé terminal n'est jamais la source de vérité finale)."""
    safe_name = secure_filename(filename)
    f = _SNIFF_DIR / safe_name
    if not safe_name or not f.exists() or f.suffix != '.pcapng':
        return jsonify({'error': 'Fichier introuvable'}), 404
    return send_file(str(f), as_attachment=True)


@app.route('/api/momo-scan', methods=['POST'])
def api_momo_scan():
    """`kra momo-scan` — découverte PASSIVE des endpoints d'intégration mobile
    money (Orange Money/MTN MoMo/Wave) d'un site marchand. Aucune requête ne
    modifie l'état de la cible (jamais de fausse confirmation de paiement).
    Suivi via /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "URL cible requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, target, 'momo-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] DÉTECTION INTÉGRATION MOBILE MONEY (passif, lecture seule)")
    scan_session.log(f"[WOMA] Cible : {target}")
    scan_session.log("=" * 50)

    from core.momo_scanner import MobileMoneyScanner

    async def do_scan():
        scanner = MobileMoneyScanner()
        return await scanner.scan(target)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": target})


@app.route('/api/cms-scan', methods=['POST'])
def api_cms_scan():
    """`kra cms-scan` — identifie WordPress/PrestaShop/Joomla (credential-free,
    GET uniquement) et recherche les CVE publiques correspondant à la version
    divulguée. Suivi via /api/scan/progress/<id>."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "URL cible requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, target, 'cms-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log("[WOMA] IDENTIFICATION DU CMS (credential-free)")
    scan_session.log(f"[WOMA] Cible : {target}")
    scan_session.log("=" * 50)

    from core.cms_fingerprint import CMSFingerprinter

    async def do_scan():
        scanner = CMSFingerprinter()
        return await scanner.scan(target)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "target": target})


@app.route('/api/multi-scan', methods=['POST'])
def api_multi_scan():
    """`kra multi-scan` — lance un scan complet (`kra run`, 107 modules) SÉQUENTIELLEMENT
    sur chaque cible listée dans un fichier CSV local (une cible par ligne). Suivi via
    /api/scan/progress/<id> — chaque cible produit son propre rapport HTML+PDF."""
    if orchestrator is None:
        return jsonify({"error": "Orchestrator not initialized"}), 500

    data = request.json or {}
    csv_path = data.get('csv_path', '')
    if not csv_path:
        return jsonify({"error": "Chemin du fichier CSV requis"}), 400

    from core.i18n import normalize_lang
    lang = normalize_lang(data.get('lang', 'fr'))

    from core.multi_target import MultiTargetScanner
    scanner = MultiTargetScanner(orchestrator)
    try:
        targets_preview = scanner.load_targets(csv_path)
    except FileNotFoundError as e:
        return jsonify({"error": str(e)}), 400
    if not targets_preview:
        return jsonify({"error": "Aucune cible valide trouvée dans le CSV"}), 400

    # Garde-fou anonymat : un scan multi-cibles peut représenter des dizaines de
    # requêtes complètes ; même exigence que /api/scan/run.
    _anon_block = _anonymity_gate()
    if _anon_block:
        return jsonify({"error": _anon_block, "anonymity_blocked": True}), 403

    scan_id = uuid.uuid4().hex[:8]
    scan_session = ScanSession(scan_id, csv_path, 'multi-scan')
    with _sessions_lock:
        _scan_sessions[scan_id] = scan_session
    scan_session.log(f"[WOMA] SCAN MULTI-CIBLES ({len(targets_preview)} cible(s) — sequentiel)")
    scan_session.log(f"[WOMA] Fichier : {csv_path}")
    scan_session.log("=" * 50)

    async def do_scan():
        return await scanner.scan_all(csv_path, lang=lang)

    _run_scan_in_background(scan_session, do_scan)
    return jsonify({"scan_id": scan_id, "status": "started", "targets": len(targets_preview)})


@app.route('/api/schedule', methods=['POST'])
def api_schedule_add():
    """`kra schedule <cible> <minutes>` — programme un `kra run` automatique tant que
    ce process WOMA tourne (PAS un vrai cron système — voir core/scheduler.py)."""
    if scheduler is None:
        return jsonify({"error": "Planificateur non initialisé"}), 500
    data = request.json or {}
    target = data.get('target', '')
    interval_minutes = data.get('interval_minutes')
    if not target or not interval_minutes:
        return jsonify({"error": "Cible et intervalle (minutes) requis"}), 400
    try:
        interval_minutes = int(interval_minutes)
    except (TypeError, ValueError):
        return jsonify({"error": "Intervalle invalide"}), 400

    from core.i18n import normalize_lang
    lang = normalize_lang(data.get('lang', 'fr'))
    entry = scheduler.add(target, interval_minutes, lang=lang)
    return jsonify({"status": "scheduled", "schedule": entry})


@app.route('/api/schedule/list', methods=['GET'])
def api_schedule_list():
    """Liste les programmations actives (`kra schedule-list`)."""
    if scheduler is None:
        return jsonify({"error": "Planificateur non initialisé"}), 500
    return jsonify({"schedules": scheduler.list()})


@app.route('/api/schedule/remove', methods=['POST'])
def api_schedule_remove():
    """Retire une programmation (`kra schedule-remove <cible>`)."""
    if scheduler is None:
        return jsonify({"error": "Planificateur non initialisé"}), 500
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "Cible requise"}), 400
    removed = scheduler.remove(target)
    return jsonify({"status": "removed" if removed else "not_found", "target": target})


@app.route('/api/audit-diff', methods=['POST'])
def api_audit_diff():
    """`kra diff <cible>` — compare les deux derniers audits enregistrés pour une
    cible (constats nouveaux/corrigés/inchangés). Synchrone : ne relit que des
    instantanés JSON déjà écrits par core/scan_history.py, aucun nouveau scan."""
    data = request.json or {}
    target = data.get('target', '')
    if not target:
        return jsonify({"error": "Cible requise"}), 400
    from core.scan_history import ScanHistoryStore
    store = ScanHistoryStore(config)
    return jsonify(store.diff_latest(target))


@app.route('/api/subdomains', methods=['POST'])
def api_subdomains():
    """Énumère les sous-domaines d'un domaine (CT logs, OSINT, brute DNS)"""
    if domain_recon_engine is None:
        return jsonify({"error": "Moteur OSINT non initialisé"}), 500
    data = request.json or {}
    domain = data.get('target', '')
    options = data.get('options', {})
    if not domain:
        return jsonify({"error": "Domaine requis"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, domain, 'subdomains')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log(f"[WOMA] ÉNUMÉRATION SOUS-DOMAINES — {domain}")
    session.log("=" * 50)

    async def do_subs():
        return await domain_recon_engine.run_subdomains(domain, options)

    _run_scan_in_background(session, do_subs)
    return jsonify({"scan_id": scan_id, "status": "started", "target": domain})


@app.route('/api/domain-info', methods=['POST'])
def api_domain_info():
    """Collecte les infos OSINT d'un domaine (WHOIS, DNS, IP, SSL, e-mail)"""
    if domain_recon_engine is None:
        return jsonify({"error": "Moteur OSINT non initialisé"}), 500
    data = request.json or {}
    domain = data.get('target', '')
    options = data.get('options', {})
    if not domain:
        return jsonify({"error": "Domaine requis"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, domain, 'domain-info')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log(f"[WOMA] OSINT DOMAINE — {domain}")
    session.log("=" * 50)

    async def do_info():
        return await domain_recon_engine.run_domain_info(domain, options)

    _run_scan_in_background(session, do_info)
    return jsonify({"scan_id": scan_id, "status": "started", "target": domain})


@app.route('/api/ip-info', methods=['POST'])
def api_ip_info():
    """`kra ip <adresse>` — attribution passive d'une IP suspecte (source d'attaque
    identifiée via Fail2ban/honeypot/logs) : RDAP (propriétaire, contact abuse),
    ASN/hébergeur, reverse DNS, listes noires publiques, statut nœud Tor. Jamais
    intrusif — une seule connexion TCP de test, aucune donnée envoyée à l'IP cible."""
    if domain_recon_engine is None:
        return jsonify({"error": "Moteur OSINT non initialisé"}), 500
    data = request.json or {}
    ip = data.get('target', '').strip()
    if not ip:
        return jsonify({"error": "Adresse IP requise"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, ip, 'ip-info')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log(f"[WOMA] INVESTIGATION IP (attribution passive) — {ip}")
    session.log("=" * 50)

    async def do_info():
        return await domain_recon_engine.run_ip_info(ip)

    _run_scan_in_background(session, do_info)
    return jsonify({"scan_id": scan_id, "status": "started", "target": ip})


@app.route('/api/cdn-check', methods=['POST'])
def api_cdn_check():
    """`kra cdn-check <domaine>` — identifie si un domaine passe par un CDN/
    reverse proxy commercial connu (et lequel), ou pointe directement vers son
    serveur d'origine. Signaux croisés (en-têtes HTTP, cible CNAME, ASN, plages
    IP officielles) — jamais un résultat confirmé sur un seul indice faible."""
    if domain_recon_engine is None:
        return jsonify({"error": "Moteur OSINT non initialisé"}), 500
    data = request.json or {}
    domain = data.get('target', '').strip()
    if not domain:
        return jsonify({"error": "Domaine requis"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, domain, 'cdn-check')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log(f"[WOMA] DÉTECTION CDN / REVERSE PROXY — {domain}")
    session.log("=" * 50)

    async def do_check():
        return await domain_recon_engine.run_cdn_check(domain)

    _run_scan_in_background(session, do_check)
    return jsonify({"scan_id": scan_id, "status": "started", "target": domain})


@app.route('/api/incident-dossier', methods=['POST'])
def api_incident_dossier():
    """`kra dossier <ip>` — compile un dossier de signalement technique signé
    (RDAP/ASN/contact abuse + preuves fournies par l'opérateur, hachées SHA-256
    avec horodatage UTC, chaîne de custody) prêt à transmettre au CI-CERT ou à
    la plateforme de lutte contre la cybercriminalité. Ne désanonymise jamais
    l'attaquant — voir core/incident_dossier.py pour le raisonnement complet."""
    data = request.json or {}
    ip = data.get('target', '').strip()
    evidences = data.get('evidences', [])
    note = data.get('note', '')
    if not ip:
        return jsonify({"error": "Adresse IP requise"}), 400
    if not isinstance(evidences, list):
        return jsonify({"error": "Format de preuves invalide"}), 400

    scan_id = uuid.uuid4().hex[:8]
    session = ScanSession(scan_id, ip, 'incident-dossier')
    with _sessions_lock:
        _scan_sessions[scan_id] = session
    session.log(f"[WOMA] COMPILATION DU DOSSIER DE SIGNALEMENT — {ip}")
    session.log(f"[WOMA] Pièces jointes : {len(evidences)}")
    session.log("=" * 50)

    from core.incident_dossier import IncidentDossierBuilder

    async def do_build():
        builder = IncidentDossierBuilder(config)
        return await builder.build(ip, evidences, reporter_note=note)

    _run_scan_in_background(session, do_build)
    return jsonify({"scan_id": scan_id, "status": "started", "target": ip})


@app.route('/api/map/<path:filename>', methods=['GET'])
def api_map_download(filename):
    """Télécharge un plan de site exporté (.txt / .json)"""
    map_dir = (OUTPUT_DIR / 'maps').resolve()
    f = (map_dir / filename).resolve()
    if not str(f).startswith(str(map_dir)) or not f.exists():
        return jsonify({"error": "Fichier introuvable"}), 404
    return send_file(f, as_attachment=True)


@app.route('/api/loot/<path:filename>', methods=['GET'])
def api_loot_download(filename):
    """Télécharge un fichier de butin (données exportées)"""
    loot_dir = (OUTPUT_DIR / 'loot').resolve()
    f = (loot_dir / filename).resolve()
    # Empêcher le path traversal
    if not str(f).startswith(str(loot_dir)) or not f.exists():
        return jsonify({"error": "Fichier introuvable"}), 404
    return send_file(f, as_attachment=True)


def _cleanup_categories():
    """Retourne {catégorie: [chemins]} des artefacts LOCAUX de WOMA (côté opérateur)."""
    out = OUTPUT_DIR
    cats = {
        'reports': [out / 'reports'],
        'loot':    [out / 'loot'],
        'maps':    [out / 'maps'],
        'logs':    [out / 'logs'],
        'history': [out / 'history.json'],
    }
    # Ajouter le dossier de rapports configuré s'il diffère (ex. woma_reports)
    try:
        cfg_reports = Path(config.get('output', {}).get('path', '')).resolve()
        if cfg_reports and cfg_reports not in [p.resolve() for p in cats['reports'] if p.exists()]:
            cats['reports'].append(cfg_reports)
    except Exception:
        pass
    return cats


def _secure_delete_file(path: Path, secure: bool):
    """Supprime un fichier, avec réécriture aléatoire préalable si secure=True."""
    try:
        if secure and path.is_file():
            size = path.stat().st_size
            if size > 0:
                with open(path, 'r+b', buffering=0) as f:
                    f.write(os.urandom(size))
                    f.flush()
                    os.fsync(f.fileno())
        path.unlink()
        return True
    except Exception:
        return False


def _run_auto_cleanup(session=None):
    """Efface automatiquement les données sensibles après un audit, selon la config.
    Conserve les livrables (reports/maps). Silencieux : une seule ligne OPSEC en log."""
    cln = config.get('cleanup', {})
    if not cln.get('auto_cleanup', False):
        return
    categories = cln.get('auto_categories', ['loot', 'logs'])
    secure = cln.get('auto_secure', True)
    cats = _cleanup_categories()
    deleted = 0
    for cat in categories:
        for base in cats.get(cat, []):
            if not base.exists():
                continue
            files = [base] if base.is_file() else [f for f in base.rglob('*') if f.is_file()]
            for f in files:
                if _secure_delete_file(f, secure):
                    deleted += 1
    # Cookies du shell embarqué (en mémoire)
    try:
        from core import shell as _shell
        _shell._COOKIE_JARS.clear()
    except Exception:
        pass
    if deleted:
        mode = "sécurisé" if secure else "standard"
        line = f"[OPSEC] Auto-nettoyage {mode} : {deleted} artefact(s) sensible(s) effacé(s) ({', '.join(categories)})."
        if session is not None:
            session.log(line)
        else:
            logger.info(line)


@app.route('/api/cleanup-auto', methods=['POST'])
def api_cleanup_auto():
    """Active/désactive l'auto-nettoyage après chaque audit."""
    global config
    data = request.json or {}
    enabled = bool(data.get('enabled', True))
    cln = config.setdefault('cleanup', {})
    cln['auto_cleanup'] = enabled
    cln.setdefault('auto_categories', ['loot', 'logs'])
    cln.setdefault('auto_secure', True)
    try:
        save_config(config)
    except Exception as e:
        logger.warning(f"cleanup-auto: persistance échouée: {e}")
    return jsonify({
        'auto_cleanup': enabled,
        'categories': cln['auto_categories'],
        'message': ("Auto-nettoyage ACTIVÉ après chaque audit (données sensibles)."
                    if enabled else "Auto-nettoyage DÉSACTIVÉ."),
    })


@app.route('/api/cleanup', methods=['POST'])
def api_cleanup():
    """Efface les artefacts LOCAUX de WOMA (rapports, loot, logs, historique…).
    N'agit QUE sur la machine de l'opérateur — jamais sur une cible distante.
    dry_run (défaut) : ne fait qu'inventorier. confirm=true : supprime réellement."""
    data = request.json or {}
    requested = data.get('categories') or ['all']
    secure = bool(data.get('secure', False))
    confirm = bool(data.get('confirm', False))

    cats = _cleanup_categories()
    if 'all' in requested:
        selected = list(cats.keys())
    else:
        selected = [c for c in requested if c in cats]
    if not selected:
        return jsonify({"error": "Catégorie inconnue", "available": list(cats.keys())}), 400

    def _iter_files(paths):
        for p in paths:
            if not p.exists():
                continue
            if p.is_file():
                yield p
            else:
                for f in p.rglob('*'):
                    if f.is_file():
                        yield f

    summary = {}
    deleted_total = 0
    freed_total = 0
    for cat in selected:
        files = list(_iter_files(cats[cat]))
        size = sum((f.stat().st_size for f in files if f.exists()), 0)
        entry = {'files': len(files), 'bytes': size, 'deleted': 0}
        if confirm:
            for f in files:
                if _secure_delete_file(f, secure):
                    entry['deleted'] += 1
                    deleted_total += 1
                    freed_total += 0  # taille déjà comptée
        summary[cat] = entry

    # Réinitialiser les jars de cookies du shell embarqué (en mémoire)
    if confirm and ('all' in requested or 'loot' in selected):
        try:
            from core import shell as _shell
            _shell._COOKIE_JARS.clear()
        except Exception:
            pass

    return jsonify({
        'dry_run': not confirm,
        'secure': secure,
        'categories': summary,
        'total_files': sum(v['files'] for v in summary.values()),
        'total_bytes': sum(v['bytes'] for v in summary.values()),
        'deleted': deleted_total,
        'message': ('Inventaire (aucune suppression). Ajoutez confirm=true pour effacer.'
                    if not confirm else f"{deleted_total} fichier(s) effacé(s)"
                    + (' de façon sécurisée (réécriture aléatoire).' if secure else '.')),
    })


@app.route('/api/shell', methods=['POST'])
def api_shell():
    """Exécute une commande dans le shell embarqué de WOMA (curl/grep/dig/
    whois/nslookup/openssl s_client+x509 — émulés en Python pur — et
    ping/traceroute/testssl.sh — vrais binaires OS/externes orchestrés ;
    voir core/shell.py pour le modèle de sécurité de chacun).

    Permet à l'opérateur de rejouer les PoC du rapport (curl … | grep …) et
    de lancer des diagnostics réseau classiques directement dans le
    terminal, sans shell externe.
    """
    data = request.json or {}
    line = (data.get('command') or '').strip()
    if not line:
        return jsonify({"error": "Commande vide"}), 400

    try:
        from core import shell as _shell
    except Exception as e:
        return jsonify({"error": f"Shell embarqué indisponible : {e}"}), 500

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        output = loop.run_until_complete(_shell.run_command_line(line))
        return jsonify({"ok": True, "output": output})
    except _shell.ShellError as e:
        return jsonify({"ok": False, "output": str(e)})
    except Exception as e:
        return jsonify({"ok": False, "output": f"[erreur interne] {type(e).__name__}: {e}"})
    finally:
        loop.close()


@app.route('/api/anon-check', methods=['GET', 'POST'])
def api_anon_check():
    """Vérifie l'anonymat réel : IP de sortie vs IP réelle, proxy actif, UA envoyé."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        from core.secure_http_client import SecureHTTPClient, AnonymityError

        async def _check():
            client = SecureHTTPClient(config)
            try:
                # get_headers pour montrer le UA effectivement envoyé
                ua = client.anonymizer.get_headers().get('User-Agent', '')
                res = await client.verify_anonymity()
                res['user_agent'] = ua
                return res
            except AnonymityError as e:
                return {'anonymized': False, 'blocked': True, 'reason': str(e),
                        'real_ip': client._real_host_info.get('real_ip', '')}
            finally:
                await client.close()

        result = loop.run_until_complete(_check())
        # Enrichissement : mode d'anonymat actif + pays visé (cohérence)
        try:
            from core.anonymity import resolve as _resolve_anon
            spec = _resolve_anon(config)
            result['mode'] = spec.get('mode')
            result['mode_label'] = spec.get('label')
            anon = config.get('anonymity', {}) or {}
            result['exit_country_target'] = (anon.get('exit_country') or '').upper()
            result['coherence'] = bool(anon.get('coherence', True))
        except Exception:
            pass
        return jsonify(result)
    except Exception as e:
        return jsonify({'anonymized': False, 'error': f"{type(e).__name__}: {e}"}), 500
    finally:
        loop.close()


@app.route('/api/anon-countries', methods=['GET'])
def api_anon_countries():
    """Liste des pays de sortie disponibles (pour la cohérence d'identité)."""
    try:
        from core.geo_coherence import available_countries
        return jsonify({'countries': available_countries()})
    except Exception as e:
        return jsonify({'countries': [], 'error': f'{type(e).__name__}'}), 500


@app.route('/api/anon-mode', methods=['GET', 'POST'])
def api_anon_mode():
    """Lit ou change le MODE d'anonymat (tor/proxy/ssh/chain/direct) et ses
    paramètres (proxy, ssh, chaîne, pays de sortie, rotation). Voir core/anonymity.py.
    Les secrets (mot de passe SSH) ne sont jamais renvoyés."""
    global config
    from core.anonymity import MODES, get_mode, apply_identity

    def _status():
        anon = config.get('anonymity', {}) or {}
        ssh = anon.get('ssh', {}) or {}
        chain = anon.get('chain', {}) or {}
        return {
            'mode': get_mode(config),
            'exit_country': (anon.get('exit_country') or '').upper(),
            'rotate_per_scan': bool(anon.get('rotate_per_scan')),
            'coherence': bool(anon.get('coherence', True)),
            'proxy_url': config.get('proxy', {}).get('socks', '') or config.get('proxy', {}).get('http', ''),
            'ssh': {'host': ssh.get('host', ''), 'port': ssh.get('port', 22),
                    'username': ssh.get('username', ''), 'has_key': bool(ssh.get('key_path')),
                    'has_password': bool(ssh.get('password'))},
            'chain': {'urls': chain.get('urls', []), 'strategy': chain.get('strategy', 'cascade')},
        }

    if request.method == 'GET':
        return jsonify(_status())

    data = request.json or {}
    mode = (data.get('mode') or get_mode(config)).lower()
    if mode not in MODES:
        return jsonify({'error': f"Mode inconnu. Choisissez : {', '.join(MODES)}."}), 400

    anon = config.setdefault('anonymity', {})
    anon['mode'] = mode
    # proxy.enabled reste cohérent avec le mode (direct = pas d'anonymisation)
    config.setdefault('proxy', {})['enabled'] = (mode != 'direct')

    # Paramètres par mode
    if 'exit_country' in data:
        anon['exit_country'] = (data.get('exit_country') or '').strip()
    if 'rotate_per_scan' in data:
        anon['rotate_per_scan'] = bool(data.get('rotate_per_scan'))
    if 'coherence' in data:
        anon['coherence'] = bool(data.get('coherence'))
    if mode == 'proxy' and data.get('proxy_url'):
        url = data['proxy_url'].strip()
        if '\n' in url or '\r' in url:
            return jsonify({'error': 'URL de proxy invalide.'}), 400
        if url.lower().startswith('socks'):
            config['proxy']['socks'] = url
        else:
            config['proxy']['http'] = url
    if mode == 'ssh' and isinstance(data.get('ssh'), dict):
        s = data['ssh']
        sshcfg = anon.setdefault('ssh', {})
        for k in ('host', 'username', 'key_path'):
            if k in s:
                sshcfg[k] = str(s[k]).strip()
        if 'port' in s:
            try:
                sshcfg['port'] = int(s['port'])
            except (TypeError, ValueError):
                pass
        if 'password' in s:          # gardé en mémoire, jamais renvoyé ni journalisé
            sshcfg['password'] = s['password']
    if mode == 'chain' and isinstance(data.get('chain'), dict):
        ch = data['chain']
        chcfg = anon.setdefault('chain', {})
        if 'urls' in ch and isinstance(ch['urls'], list):
            chcfg['urls'] = [str(u).strip() for u in ch['urls'] if str(u).strip()]
        if ch.get('strategy') in ('cascade', 'rotate'):
            chcfg['strategy'] = ch['strategy']

    # Appliquer la cohérence (langue/fuseau/GPS) + pays Tor (+ rotation immédiate si demandé)
    applied = apply_identity(config, rotate=bool(data.get('rotate_now')))
    try:
        save_config(config)
    except Exception as e:
        logger.warning(f"anon-mode: persistance échouée: {e}")
    logger.info(f"Mode d'anonymat → {mode}" + (f" (pays {anon.get('exit_country')})"
                                               if anon.get('exit_country') else ''))
    return jsonify({'message': f"Mode d'anonymat : {mode}.", 'applied': applied, **_status()})


@app.route('/api/anon-toggle', methods=['POST'])
def api_anon_toggle():
    """Active/désactive l'anonymat (Tor) à chaud. off = utiliser l'IP réelle.
    Effet immédiat (config partagée par référence) + persistance dans identity.yaml."""
    global config
    data = request.json or {}
    enabled = bool(data.get('enabled', True))
    try:
        config.setdefault('proxy', {})['enabled'] = enabled
        persisted = True
        try:
            save_config(config)
        except Exception as e:
            persisted = False
            logger.warning(f"anon-toggle: persistance échouée: {e}")
        if enabled:
            msg = "Anonymat ACTIVÉ — le trafic d'audit repassera par Tor."
        else:
            msg = "Anonymat DÉSACTIVÉ — vos requêtes utiliseront votre IP réelle."
        return jsonify({'enabled': enabled, 'persisted': persisted, 'message': msg})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


def _scan_auth_status():
    """État de la session d'audit, SANS révéler les valeurs secrètes
    (cookie, jeton) — ni au navigateur, ni dans les journaux."""
    sa = config.get('scan_auth', {}) or {}
    return {
        'enabled': bool(sa.get('enabled', False)),
        'scope_host': sa.get('scope_host', ''),
        'has_cookie': bool((sa.get('cookies', '') or '').strip()),
        'header_names': sorted((sa.get('headers', {}) or {}).keys()),
        'keep_jar': bool(sa.get('keep_jar', False)),
    }


@app.route('/api/scan-auth', methods=['GET', 'POST', 'DELETE'])
def api_scan_auth():
    """Session d'audit authentifié (audit des zones protégées par connexion).

    La session n'est conservée QU'EN MÉMOIRE (jamais écrite dans identity.yaml
    ni dans les rapports) et expire avec la session WOMA. Les valeurs secrètes
    ne sont jamais renvoyées. Voir core/secure_http_client.py pour l'application
    côté client (cookie/en-têtes envoyés uniquement à l'hôte audité)."""
    global config
    if request.method == 'GET':
        return jsonify(_scan_auth_status())

    if request.method == 'DELETE':
        config['scan_auth'] = {'enabled': False, 'scope_host': '', 'cookies': '',
                               'headers': {}, 'keep_jar': False}
        return jsonify({'message': 'Session d\'audit effacée.', **_scan_auth_status()})

    data = request.json or {}
    scope = (data.get('scope_host') or '').strip()
    if not scope:
        return jsonify({'error': 'scope_host requis (hôte de la cible auditée).'}), 400
    cookies = (data.get('cookies') or '').strip()
    bearer = (data.get('bearer') or '').strip()
    headers = data.get('headers') or {}
    if bearer:
        headers = {**headers, 'Authorization': f'Bearer {bearer}'}
    # Refus des valeurs contenant un saut de ligne (anti-injection d'en-tête)
    for k, v in {**headers, '_cookie': cookies}.items():
        if '\n' in str(v) or '\r' in str(v):
            return jsonify({'error': 'Valeur invalide (saut de ligne interdit).'}), 400
    if not cookies and not headers:
        return jsonify({'error': 'Fournir un cookie ou un jeton (bearer).'}), 400
    config['scan_auth'] = {
        'enabled': True, 'scope_host': scope, 'cookies': cookies,
        'headers': headers, 'keep_jar': bool(data.get('keep_jar', False)),
    }
    logger.info(f"Session d'audit définie pour {scope} (valeurs non journalisées).")
    return jsonify({'message': f'Session d\'audit activée pour {scope}.', **_scan_auth_status()})


@app.route('/api/scan-auth/login', methods=['POST'])
async def api_scan_auth_login():
    """Connexion automatique à l'application auditée (formulaire ou API JSON) :
    WOMA se connecte avec les identifiants fournis (via le client sécurisé, donc
    Tor si actif), capture la session et la mémorise dans scan_auth. Les
    identifiants et la session ne sont ni journalisés ni renvoyés."""
    global config
    data = request.json or {}
    login_url = (data.get('login_url') or '').strip()
    if not login_url or not login_url.lower().startswith(('http://', 'https://')):
        return jsonify({'error': 'login_url valide requis (http(s)://...).'}), 400

    # Champs : soit un dict explicite, soit user/password + noms de champs
    fields = data.get('fields')
    if not isinstance(fields, dict) or not fields:
        user = data.get('user', '')
        password = data.get('password', '')
        if not user or not password:
            return jsonify({'error': 'Fournir « fields », ou « user » et « password ».'}), 400
        fields = {data.get('user_field', 'email'): user,
                  data.get('pass_field', 'password'): password}

    content_type = (data.get('content_type') or 'json').lower()
    if content_type not in ('json', 'form'):
        content_type = 'json'

    from core.auth_session import FormLogin
    try:
        result = await FormLogin(config).login(
            login_url, fields, content_type=content_type,
            method=(data.get('method') or 'POST'),
            token_key=data.get('token_key'),
            success_contains=data.get('success_contains'),
            verify_url=data.get('verify_url'))
    except Exception as e:
        logger.warning(f"Connexion d'audit : erreur {type(e).__name__}")
        return jsonify({'error': f'Connexion impossible : {type(e).__name__}'}), 502

    if not result.get('ok'):
        return jsonify({'ok': False, 'detail': result.get('detail', 'Échec de connexion'),
                        'status': result.get('status')}), 200

    headers = {}
    if result.get('bearer'):
        headers['Authorization'] = f"Bearer {result['bearer']}"
    config['scan_auth'] = {
        'enabled': True, 'scope_host': result['scope_host'],
        'cookies': result.get('cookies', ''), 'headers': headers, 'keep_jar': False,
    }
    return jsonify({'ok': True, 'detail': 'Connexion réussie, session mémorisée.',
                    'verified': result.get('verified'), **_scan_auth_status()})


@app.route('/api/scan-auth/check', methods=['POST'])
async def api_scan_auth_check():
    """Vérifie que la session d'audit fonctionne : récupère une URL protégée
    AVEC puis SANS la session et compare. Si les deux réponses diffèrent (ex. 200
    contre 401/redirection vers la connexion), la session est bien active."""
    global config
    import copy as _copy
    from core.secure_http_client import SecureHTTPClient
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url.lower().startswith(('http://', 'https://')):
        return jsonify({'error': 'url valide requise (http(s)://...).'}), 400
    if not config.get('scan_auth', {}).get('enabled'):
        return jsonify({'error': 'Aucune session d\'audit active (voir kra auth).'}), 400

    async def _status(cfg):
        cli = SecureHTTPClient(cfg)
        try:
            body, st, _ = await cli.get(url)
            return st, body
        finally:
            await cli.close()

    try:
        with_cfg = config
        without_cfg = _copy.deepcopy(config)
        without_cfg['scan_auth'] = {'enabled': False}
        st_auth, body_auth = await _status(with_cfg)
        st_anon, _ = await _status(without_cfg)
    except Exception as e:
        return jsonify({'error': f'Requête impossible : {type(e).__name__}'}), 502

    # Indice de « page de connexion » : signe que la session n'est PAS prise en compte
    looks_login = any(w in body_auth.lower() for w in ('login', 'se connecter', 'sign in', 'connexion')) \
        and st_auth in (200, 401, 403)
    authenticated = (st_auth != st_anon) and (200 <= st_auth < 400) and not (st_anon == st_auth)
    return jsonify({
        'authenticated': bool(authenticated),
        'status_with_session': st_auth,
        'status_without_session': st_anon,
        'warning_login_page': bool(looks_login and authenticated is False),
        'scope_host': config.get('scan_auth', {}).get('scope_host', ''),
    })


@app.route('/api/idor', methods=['POST'])
async def api_idor():
    """Détection IDOR / BOLA inter-comptes (OWASP API1). Nécessite une session
    d'audit active (kra auth). Lecture seule. Voir core/idor_scanner.py."""
    global config
    from core.idor_scanner import IDORScanner
    data = request.json or {}
    url_template = (data.get('url') or '').strip()
    own_id = str(data.get('own_id', '')).strip()
    others = data.get('other_ids') or []
    if isinstance(others, str):
        others = [x.strip() for x in others.split(',') if x.strip()]
    if not url_template or not own_id or not others:
        return jsonify({'error': 'Fournir url (avec {id}), own_id et other_ids.'}), 400
    if not url_template.lower().startswith(('http://', 'https://')):
        return jsonify({'error': 'URL http(s) valide requise.'}), 400
    try:
        result = await IDORScanner(config).scan(url_template, own_id, [str(o) for o in others])
    except Exception as e:
        logger.warning(f"IDOR : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


# ====================================================================== #
#  PHASE 2 — Audit des API modernes (OpenAPI, GraphQL, JWT)
#  Lecture seule / non destructif. Trafic via le client sécurisé (Tor si actif).
# ====================================================================== #
@app.route('/api/openapi', methods=['POST'])
async def api_openapi():
    """Importe un document OpenAPI/Swagger (URL ou texte) et audite l'API :
    inventaire des endpoints, endpoints accessibles sans authentification,
    candidats BOLA/IDOR. Voir core/openapi_audit.py."""
    from core.openapi_audit import OpenAPIAuditor
    data = request.json or {}
    source = (data.get('source') or '').strip()
    if not source:
        return jsonify({'error': "Fournir « source » : URL du document OpenAPI "
                                 "ou son contenu (JSON/YAML)."}), 400
    base_override = (data.get('base_url') or '').strip() or None
    try:
        result = await OpenAPIAuditor(config).audit(source, base_override=base_override)
    except Exception as e:
        logger.warning(f"OpenAPI : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/graphql', methods=['POST'])
async def api_graphql():
    """Audite un endpoint GraphQL : introspection activée, champs sensibles,
    absence de limite de profondeur. Non destructif. Voir core/graphql_audit.py."""
    from core.graphql_audit import GraphQLAuditor
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url.lower().startswith(('http://', 'https://')):
        return jsonify({'error': 'url http(s) valide requise.'}), 400
    try:
        result = await GraphQLAuditor(config).audit(url)
    except Exception as e:
        logger.warning(f"GraphQL : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/jwt', methods=['POST'])
def api_jwt():
    """Analyse HORS LIGNE d'un JWT (alg=none, secret faible, exp manquant,
    confusion d'algorithme). Aucun appel réseau. Voir core/jwt_audit.py."""
    from core.jwt_audit import JWTAuditor
    data = request.json or {}
    token = (data.get('token') or '').strip()
    if not token:
        return jsonify({'error': 'Fournir « token » (le JWT à analyser).'}), 400
    result = JWTAuditor().analyze(token, public_key=(data.get('public_key') or '').strip() or None)
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


# ====================================================================== #
#  PHASE 3 — Composants front vulnérables et secrets exposés
#  Lecture seule. Trafic via le client sécurisé (Tor si actif).
# ====================================================================== #
@app.route('/api/front', methods=['POST'])
async def api_front():
    """Inventaire des bibliothèques front + CVE connues, source maps exposées,
    commentaires sensibles. Voir core/front_audit.py."""
    from core.front_audit import FrontAuditor
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'url requise.'}), 400
    try:
        result = await FrontAuditor(config).audit(url)
    except Exception as e:
        logger.warning(f"Front : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/secrets', methods=['POST'])
async def api_secrets():
    """Recherche de secrets exposés dans les bundles JS (clés API, jetons,
    endpoints internes), valeurs masquées. Voir core/secret_scanner.py."""
    from core.secret_scanner import SecretScanner
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'url requise.'}), 400
    try:
        result = await SecretScanner(config).scan(url)
    except Exception as e:
        logger.warning(f"Secrets : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


# ====================================================================== #
#  PHASE 4 — Reconnaissance avancée (takeover, CORS/cloud, surveillance)
# ====================================================================== #
@app.route('/api/takeover', methods=['POST'])
async def api_takeover():
    """Détection de prise de contrôle de sous-domaine (CNAME orphelins vers des
    services non réclamés). Voir core/takeover_scanner.py."""
    from core.takeover_scanner import TakeoverScanner
    data = request.json or {}
    subs = data.get('subdomains') or []
    if isinstance(subs, str):
        subs = [x.strip() for x in re.split(r'[,\s]+', subs) if x.strip()]
    if not subs:
        return jsonify({'error': 'Fournir « subdomains » (liste ou séparés par des virgules).'}), 400
    try:
        result = await TakeoverScanner(config).scan([str(s) for s in subs])
    except Exception as e:
        logger.warning(f"Takeover : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/cors', methods=['POST'])
async def api_cors():
    """Audit CORS (origine reflétée, credentials, origine null, regex faible) et
    exposition cloud (listing de bucket). Voir core/cors_cloud_audit.py."""
    from core.cors_cloud_audit import CorsCloudAuditor
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'url requise.'}), 400
    try:
        result = await CorsCloudAuditor(config).audit(url)
    except Exception as e:
        logger.warning(f"CORS : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/monitor', methods=['POST'])
def api_monitor():
    """Surveillance de surface : enregistre un instantané (action=snapshot) ou
    compare les deux derniers et renvoie les alertes (action=diff).
    Voir core/surface_monitor.py."""
    from core.surface_monitor import SurfaceMonitor
    data = request.json or {}
    target = (data.get('target') or '').strip()
    action = (data.get('action') or 'diff').lower()
    if not target:
        return jsonify({'error': 'target requis.'}), 400
    try:
        mon = SurfaceMonitor(config)
        if action == 'snapshot':
            surface = data.get('surface') or {}
            path = mon.snapshot(target, surface)
            return jsonify({'message': 'Instantané de surface enregistré.',
                            'snapshots_count': len(mon.list_snapshots(target))})
        return jsonify(mon.diff_latest(target))
    except Exception as e:
        logger.warning(f"Monitor : erreur {type(e).__name__}")
        return jsonify({'error': f'Opération impossible : {type(e).__name__}'}), 500


# ====================================================================== #
#  PHASE 5 — Qualité des preuves (HAR + curl rejouable)
# ====================================================================== #
@app.route('/api/evidence', methods=['POST'])
async def api_evidence():
    """Capture une preuve requête/réponse (HAR) et une commande curl rejouable
    pour une requête d'audit. Trafic via le client sécurisé. Voir core/evidence.py."""
    from core.evidence import EvidenceCollector
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url.lower().startswith(('http://', 'https://')):
        return jsonify({'error': 'url http(s) valide requise.'}), 400
    method = (data.get('method') or 'GET').upper()
    headers = data.get('headers') or {}
    body = data.get('body')
    mask = data.get('mask', True) is not False
    try:
        result = await EvidenceCollector(config).capture(method, url, headers=headers,
                                                         body=body, mask=mask)
    except Exception as e:
        logger.warning(f"Evidence : erreur {type(e).__name__}")
        return jsonify({'error': f'Capture impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    return jsonify(result)


# ====================================================================== #
#  Communication avec un port ouvert (banner grab + échange)
#  Via Tor si l'anonymat est actif. Non destructif (lecture + sonde choisie).
# ====================================================================== #
@app.route('/api/port-comm', methods=['POST'])
async def api_port_comm():
    """Dialogue avec un service sur un port ouvert : bannière, sonde, réponse.
    Voir core/port_comm.py."""
    from core.port_comm import PortCommunicator, build_http_probe, decode_send
    data = request.json or {}
    host = (data.get('host') or '').strip()
    if '://' in host:
        from urllib.parse import urlparse as _u
        host = _u(host).hostname or host
    try:
        port = int(data.get('port'))
        if not (0 < port < 65536):
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({'error': 'Port invalide (1-65535).'}), 400
    if not host:
        return jsonify({'error': 'Hôte requis.'}), 400

    _http_ports = {80, 443, 8080, 8443, 8000, 8888}
    tls = bool(data.get('tls')) or port in (443, 8443)
    try:
        timeout = min(max(float(data.get('timeout', 8)), 1), 30)
    except (TypeError, ValueError):
        timeout = 8.0

    send = None
    if data.get('http') or (not data.get('send') and port in _http_ports):
        method = (data.get('method') or 'HEAD').upper()
        if method not in ('HEAD', 'GET', 'OPTIONS'):
            method = 'HEAD'
        send = build_http_probe(host, method=method, path=(data.get('path') or '/'))
    elif data.get('send'):
        send = decode_send(str(data.get('send')))

    try:
        result = await PortCommunicator(config).probe(host, port, send=send, timeout=timeout, tls=tls)
    except Exception as e:
        logger.warning(f"port-comm : erreur {type(e).__name__}")
        return jsonify({'error': f'Connexion impossible : {type(e).__name__}'}), 502
    result['host'] = host
    result['port'] = port
    return jsonify(result)


@app.route('/api/port-session', methods=['POST'])
def api_port_session():
    """Session de communication persistante avec un port ouvert (dialogue en
    plusieurs échanges). Actions : open / send / recv / close / list.
    Voir core/port_session.py."""
    from core.port_session import get_manager
    from core.port_comm import decode_send
    data = request.json or {}
    action = (data.get('action') or '').lower()
    mgr = get_manager()

    if action == 'open':
        host = (data.get('host') or '').strip()
        if '://' in host:
            from urllib.parse import urlparse as _u
            host = _u(host).hostname or host
        try:
            port = int(data.get('port'))
            if not (0 < port < 65536):
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({'error': 'Port invalide (1-65535).'}), 400
        if not host:
            return jsonify({'error': 'Hôte requis.'}), 400
        tls = bool(data.get('tls')) or port in (443, 8443)
        return jsonify(mgr.open(config, host, port, tls=tls))

    if action == 'send':
        sid = (data.get('id') or '').strip()
        raw = data.get('data', '')
        payload = decode_send(str(raw))
        if data.get('newline', True):
            payload = payload + b'\r\n'
        return jsonify(mgr.send(sid, payload))

    if action == 'recv':
        sid = (data.get('id') or '').strip()
        return jsonify(mgr.recv(sid))

    if action == 'close':
        sid = (data.get('id') or '').strip()
        return jsonify(mgr.close(sid))

    if action == 'list':
        return jsonify(mgr.list())

    return jsonify({'error': 'Action inconnue (open/send/recv/close/list).'}), 400


# ====================================================================== #
#  Vulnérabilités modernes supplémentaires (détection, non destructif)
# ====================================================================== #
def _simple_url_scan(request_obj, scanner_factory, err_label):
    """Fabrique commune : lit une url, lance un scanner, renvoie les constats."""
    data = request_obj.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return None, (jsonify({'error': 'url requise.'}), 400)
    return (url, data), None


@app.route('/api/proto-pollution', methods=['POST'])
async def api_proto_pollution():
    """Détection de pollution de prototype. Voir core/proto_pollution.py."""
    from core.proto_pollution import ProtoPollutionScanner
    parsed, err = _simple_url_scan(request, None, 'proto')
    if err:
        return err
    url, _ = parsed
    try:
        result = await ProtoPollutionScanner(config).scan(url)
    except Exception as e:
        logger.warning(f"proto-pollution : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/cache-poisoning', methods=['POST'])
async def api_cache_poisoning():
    """Détection d'empoisonnement de cache web. Voir core/cache_poisoning.py."""
    from core.cache_poisoning import CachePoisoningScanner
    parsed, err = _simple_url_scan(request, None, 'cache')
    if err:
        return err
    url, _ = parsed
    try:
        result = await CachePoisoningScanner(config).scan(url)
    except Exception as e:
        logger.warning(f"cache-poisoning : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/deserialization', methods=['POST'])
async def api_deserialization():
    """Détection de surface de désérialisation (sans exploitation). Voir core/deserialization.py."""
    from core.deserialization import DeserializationScanner
    parsed, err = _simple_url_scan(request, None, 'deser')
    if err:
        return err
    url, _ = parsed
    try:
        result = await DeserializationScanner(config).scan(url)
    except Exception as e:
        logger.warning(f"deserialization : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/mass-assignment', methods=['POST'])
async def api_mass_assignment():
    """Exposition excessive de données + mass assignment. La sonde d'écriture
    (write=true) n'est faite que sur demande explicite. Voir core/mass_assignment.py."""
    from core.mass_assignment import MassAssignmentScanner
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'url requise.'}), 400
    write_probe = bool(data.get('write'))
    method = (data.get('method') or 'PUT').upper()
    try:
        result = await MassAssignmentScanner(config).scan(url, method=method, write_probe=write_probe)
    except Exception as e:
        logger.warning(f"mass-assignment : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/ssh-keys', methods=['POST'])
async def api_ssh_keys():
    """Chasse aux clés SSH privées exposées via le web (détection non intrusive,
    aucune connexion SSH tentée). Voir core/ssh_key_hunter.py."""
    from core.ssh_key_hunter import SSHKeyHunter
    data = request.json or {}
    url = (data.get('url') or '').strip()
    if not url:
        return jsonify({'error': 'url requise.'}), 400
    try:
        result = await SSHKeyHunter(config).hunt(url)
    except Exception as e:
        logger.warning(f"ssh-keys : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


@app.route('/api/github-audit', methods=['POST'])
async def api_github_audit():
    """Audit de sécurité d'un dépôt GitHub (public ou privé). Le jeton PAT n'est
    jamais journalisé ni renvoyé. Voir core/github_audit.py."""
    from core.github_audit import GitHubAuditor
    data = request.json or {}
    repo = (data.get('repo') or '').strip()
    if not repo:
        return jsonify({'error': 'repo requis (owner/repo ou URL GitHub).'}), 400
    token = data.get('token') or None
    history = data.get('history', True)
    try:
        result = await GitHubAuditor(config).audit(repo, token=token, history=bool(history))
    except Exception as e:
        logger.warning(f"github-audit : erreur {type(e).__name__}")
        return jsonify({'error': f'Analyse impossible : {type(e).__name__}'}), 502
    # Ne jamais renvoyer le jeton, même si le client l'a transmis.
    if 'error' in result:
        return jsonify(result), 400
    result['vulnerabilities'] = [v.to_dict() for v in result.get('vulnerabilities', [])]
    return jsonify(result)


# ====================================================================== #
#  Journal des échanges entre les deux serveurs (contrôle d'égress)
# ====================================================================== #
# Endpoints de scan automatiquement journalisés : une session d'échanges est
# ouverte avant l'appel et close après, pour capturer toutes les requêtes HTTP
# réellement émises vers la cible (et les réponses reçues).
_EXCH_LABELS = {
    '/api/scan/gui': 'Scan graphique',
    '/api/scan/run': 'Scan complet',
    '/api/ssh-keys': 'Clés SSH exposées',
    '/api/github-audit': 'Audit dépôt GitHub',
    '/api/proto-pollution': 'Pollution de prototype',
    '/api/cache-poisoning': 'Empoisonnement de cache',
    '/api/deserialization': 'Désérialisation',
    '/api/mass-assignment': 'Mass assignment',
    '/api/openapi': 'Audit OpenAPI',
    '/api/graphql': 'Audit GraphQL',
    '/api/jwt': 'Audit JWT',
    '/api/front': 'Audit front',
    '/api/secrets': 'Secrets exposés',
    '/api/takeover': 'Takeover de sous-domaine',
    '/api/cors': 'Audit CORS',
    '/api/monitor': 'Surveillance de surface',
    '/api/evidence': 'Preuve rejouable',
    '/api/idor': 'IDOR / BOLA',
    '/api/port-comm': 'Communication avec un port',
}


def _anon_meta() -> dict:
    """Résumé de la voie d'anonymat active (sans requête réseau), pour l'en-tête
    d'une session d'échanges."""
    try:
        from core.anonymity import resolve as _resolve_anon
        spec = _resolve_anon(config) or {}
        return {'mode_label': spec.get('label', ''),
                'anonymizing': bool(spec.get('anonymizing'))}
    except Exception:
        return {'mode_label': '', 'anonymizing': None}


@app.before_request
def _exchange_begin():
    """Ouvre une session de journal pour les endpoints de scan connus."""
    from flask import g
    from core import exchange_log
    if request.method == 'POST' and request.path in _EXCH_LABELS:
        data = request.get_json(silent=True) or {}
        target = (data.get('target') or data.get('url') or data.get('host')
                  or data.get('repo') or '')
        g.exch_id = exchange_log.begin(_EXCH_LABELS[request.path], str(target), _anon_meta())


@app.after_request
def _exchange_end(response):
    """Clôt la session de journal ouverte pour cette requête."""
    try:
        from flask import g
        from core import exchange_log
        sid = getattr(g, 'exch_id', None)
        if sid:
            exchange_log.end(sid)
    except Exception:
        pass
    return response


@app.route('/api/exchanges/list', methods=['GET'])
def api_exchanges_list():
    """Liste les sessions d'échanges (résumés), du plus récent au plus ancien."""
    from core import exchange_log
    return jsonify({'sessions': exchange_log.list_summaries()})


@app.route('/api/exchanges/get', methods=['GET'])
def api_exchanges_get():
    """Détail d'une session : tous les échanges requête/réponse."""
    from core import exchange_log
    sid = (request.args.get('id') or '').strip()
    s = exchange_log.get(sid) if sid else None
    if not s:
        return jsonify({'error': 'Session introuvable.'}), 404
    return jsonify(s)


@app.route('/api/exchanges/clear', methods=['POST'])
def api_exchanges_clear():
    """Vide tout le journal des échanges (en mémoire)."""
    from core import exchange_log
    n = exchange_log.clear()
    return jsonify({'cleared': n})


# ====================================================================== #
#  Mise à jour automatique (mode Desktop)
# ====================================================================== #
@app.route('/api/update/check', methods=['GET'])
def api_update_check():
    """Vérifie si une nouvelle version de WOMA est disponible (manifeste officiel)."""
    from core import updater
    try:
        return jsonify(updater.check(config))
    except Exception as e:
        logger.debug(f"update/check : {type(e).__name__}")
        return jsonify({'update_available': False, 'error': 'Vérification impossible.'})


@app.route('/api/update/download', methods=['POST'])
def api_update_download():
    """Télécharge l'installateur de la dernière version, vérifie son empreinte,
    puis le lance (l'installateur ferme WOMA et remplace les fichiers)."""
    from core import updater
    try:
        result = updater.download_and_launch(config)
    except Exception as e:
        logger.warning(f"update/download : {type(e).__name__}")
        return jsonify({'error': 'Mise à jour impossible.'}), 502
    if result.get('error'):
        return jsonify(result), 400
    return jsonify(result)


@app.route('/api/config', methods=['GET', 'POST'])
def api_config():
    """Gère la configuration"""
    global config

    if request.method == 'GET':
        # Ne jamais renvoyer le hash d'authentification au client, même à un
        # opérateur déjà authentifié (pas de raison de l'exposer côté navigateur).
        # Idem pour la session d'audit (scan_auth) : secrets masqués.
        safe_config = {k: v for k, v in config.items() if k not in ('auth', 'scan_auth')}
        if 'auth' in config:
            safe_config['auth'] = {'enabled': config['auth'].get('enabled', True),
                                    'username': config['auth'].get('username', '')}
        safe_config['scan_auth'] = _scan_auth_status()
        return jsonify(safe_config)
    else:
        try:
            new_config = request.json or {}
            # `auth` ne se modifie jamais via ce endpoint générique (pas de
            # validation de l'ancien mot de passe ici) — sinon n'importe quel
            # appel pourrait désactiver l'authentification ou injecter un hash.
            new_config.pop('auth', None)
            config.update(new_config)
            save_config(config)
            return jsonify({"status": "ok", "message": "Configuration saved"})
        except Exception as e:
            logger.error(f"Config save error: {e}")
            return jsonify({"error": str(e)}), 500

@app.route('/api/commands', methods=['GET'])
def api_commands():
    """Liste toutes les commandes disponibles"""
    return jsonify({
        "commands": {
            "run": "Scan complet (107 modules, 12 familles)",
            "scan": "Scan rapide",
            "graph": "Mode graphique",
            "topology": "Topologie réseau",
            "heatmap": "Heatmap",
            "report": "Générer un rapport"
        },
        "families": {
            "info": "Information Gathering (10)",
            "conf": "Configuration (12)",
            "idnt": "Identity Management (5)",
            "athn": "Authentication (10)",
            "athz": "Authorization (4)",
            "sess": "Session Management (9)",
            "inpv": "Input Validation (19)",
            "errh": "Error Handling (2)",
            "cryp": "Cryptography (4)",
            "busl": "Business Logic (9)",
            "clnt": "Client-side (13)",
            "apit": "API Testing (4)"
        }
    })

@app.route('/api/history', methods=['GET', 'POST'])
def api_history():
    """Gère l'historique des scans"""
    history_file = OUTPUT_DIR / 'history.json'
    history_file.parent.mkdir(parents=True, exist_ok=True)
    
    if request.method == 'GET':
        if history_file.exists():
            try:
                with open(history_file, 'r', encoding='utf-8') as f:
                    return jsonify(json.load(f))
            except Exception as e:
                logger.error(f"History read error: {e}")
                return jsonify([])
        return jsonify([])
    else:
        try:
            entry = request.json
            history = []
            
            if history_file.exists():
                with open(history_file, 'r', encoding='utf-8') as f:
                    history = json.load(f)
            
            history.insert(0, entry)
            history = history[:50]
            
            with open(history_file, 'w', encoding='utf-8') as f:
                json.dump(history, f, indent=2)
            
            return jsonify({"status": "ok"})
        except Exception as e:
            logger.error(f"History save error: {e}")
            return jsonify({"error": str(e)}), 500

def _get_reports_dir() -> Path:
    """Retourne le dossier des rapports (créé si absent)"""
    d = Path(config.get('output', {}).get('path', str(REPORTS_DIR)))
    d.mkdir(parents=True, exist_ok=True)
    return d

def _list_reports():
    """Liste tous les rapports HTML non vides"""
    d = _get_reports_dir()
    reports = []
    for f in sorted(d.glob('*.html'), key=lambda p: p.stat().st_mtime, reverse=True):
        if f.stat().st_size > 200:  # ignorer les placeholders vides
            reports.append(f)
    return reports

@app.route('/api/reports', methods=['GET'])
def api_reports_list():
    """Liste tous les rapports disponibles"""
    reports = []
    for f in _list_reports():
        reports.append({
            'name':   f.name,
            'url':    f'/api/report/file/{f.name}',
            'size':   f.stat().st_size,
            'date':   datetime.fromtimestamp(f.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            'target': f.stem.replace('scan_', '').rsplit('_', 2)[0]
        })
    return jsonify({'reports': reports, 'count': len(reports)})

@app.route('/api/report/file/<path:filename>', methods=['GET'])
def api_report_by_name(filename):
    """Sert un rapport par son nom de fichier exact (HTML, PDF signé, ou JSON).
    ?download=1 force le téléchargement (bouton « Télécharger »/« Exporter »
    du terminal) plutôt qu'un affichage inline dans le navigateur."""
    d = _get_reports_dir()
    f = d / filename
    if f.exists() and f.suffix in ('.html', '.pdf', '.json'):
        force_download = request.args.get('download') == '1'
        return send_file(f, as_attachment=force_download)
    return jsonify({"error": "Rapport introuvable"}), 404


@app.route('/api/report/verify', methods=['POST'])
def api_report_verify():
    """Vérifie la signature (SHA-256 + Ed25519) d'un rapport — détecte toute
    modification depuis sa génération par WOMA."""
    data = request.json or {}
    filename = data.get('filename', '')
    if not filename:
        return jsonify({"error": "Nom de fichier requis"}), 400

    d = _get_reports_dir()
    f = (d / filename).resolve()
    if not str(f).startswith(str(d.resolve())) or not f.exists():
        return jsonify({"error": "Rapport introuvable"}), 404

    from core.report_signer import ReportSigner
    result = ReportSigner().verify_file(str(f))
    return jsonify(result)

@app.route('/api/report/latest', methods=['GET'])
def api_latest_report():
    """Retourne le rapport le plus récent"""
    reports = _list_reports()
    if reports:
        return send_file(reports[0])
    # Aucun rapport — en générer un vide avec message clair
    return jsonify({"error": "Aucun rapport disponible — lancez d'abord un scan"}), 404

@app.route('/api/report/<report_id>', methods=['GET'])
def api_report(report_id):
    """Compatibilité : accepte un ID numérique (Date.now) ou un nom de fichier"""
    d = _get_reports_dir()

    # 1. Nom de fichier direct
    f = d / report_id
    if f.exists() and f.suffix == '.html':
        return send_file(f)

    # 2. Format scan_{report_id}.html
    f2 = d / f"scan_{report_id}.html"
    if f2.exists():
        return send_file(f2)

    # 3. ID numérique (Date.now) → retourner le rapport le plus récent
    if report_id.isdigit():
        reports = _list_reports()
        if reports:
            return send_file(reports[0])

    return jsonify({"error": "Rapport introuvable"}), 404

# ===== GESTION DES ERREURS =====
@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Not found"}), 404

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {error}")
    return jsonify({"error": "Internal server error"}), 500

def _scheduler_loop():
    """Thread dédié : vérifie toutes les 60s les scans récurrents dus (kra schedule)
    et déclenche `kra run` automatiquement. Ne fait RIEN si aucune programmation
    n'existe — coût nul pour les opérateurs qui n'utilisent pas cette fonctionnalité.
    Voir core/scheduler.py pour la limite honnête (pas un vrai cron système)."""
    import time
    while True:
        time.sleep(60)
        if scheduler is None or orchestrator is None:
            continue
        try:
            due = scheduler.due_schedules()
        except Exception as e:
            logger.error(f"[scheduler] Erreur lecture des échéances : {e}")
            continue
        for entry in due:
            target = entry['target']
            lang = entry.get('lang', 'fr')
            logger.info(f"[scheduler] Scan récurrent dû pour {target} (intervalle {entry['interval_minutes']}min)")
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(orchestrator.execute(f'run --lang={lang}', target))
                scheduler.mark_run(target)
            except Exception as e:
                logger.error(f"[scheduler] Échec du scan récurrent de {target} : {e}")
                scheduler.mark_run(target)  # on avance quand même l'échéance — évite une rafale de tentatives
            finally:
                loop.close()


# ===== LANCEMENT =====
if __name__ == '__main__':
    # Créer les dossiers nécessaires
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    port = int(os.environ.get('WOMA_PORT', 5000))
    debug = os.environ.get('WOMA_DEBUG', 'false').lower() == 'true'
    # Loopback par défaut : maintenant que l'authentification protège
    # l'interface, exposer sur le réseau reste un choix explicite de
    # l'opérateur (WOMA_HOST=0.0.0.0), pas un défaut silencieux.
    host = os.environ.get('WOMA_HOST', '127.0.0.1')

    print("\n" + "="*60)
    print(f"🚀 WOMA Web Server démarré")
    print(f"📁 Répertoire: {BASE_DIR}")
    print(f"💾 Données: {DATA_DIR}" + (" (mode Desktop)" if is_desktop_mode() else ""))
    print(f"🌐 Interface: http://localhost:{port}" + (" (accessible réseau : WOMA_HOST=0.0.0.0)" if host == '0.0.0.0' else ""))
    print(f"🔧 Debug mode: {debug}")
    print(f"✅ PortScanner: {'OK' if port_scanner else '❌'}")
    print(f"✅ ServiceDetector: {'OK' if service_detector else '❌'}")
    print(f"✅ TechnologyDetector: {'OK' if technology_detector else '❌'}")
    print(f"✅ Orchestrateur: {'OK' if orchestrator else '❌'}")
    print("="*60 + "\n")

    # Le rechargeur Werkzeug (debug=True) réimporte ce module dans un processus
    # parent ET un processus enfant — sans cette garde, le thread du planificateur
    # démarrerait deux fois et déclencherait chaque scan récurrent en double.
    if not debug or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        threading.Thread(target=_scheduler_loop, daemon=True).start()

    app.run(host=host, port=port, debug=debug)