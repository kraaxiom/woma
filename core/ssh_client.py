# core/ssh_client.py
"""
WOMA SSH Audit — audit white-box distant via SSH/SFTP + audit d'exposition SSH
================================================================================
Commandes terminal :
  kra ssh-scan <host>[:port] [--ports 22,2222]   Détecte l'exposition/les
                                        faiblesses SSH — AUCUN identifiant requis
  kra ssh-connect <user@host[:port]>   Ouvre une session SSH (mot de passe ou clé)
  kra ssh-repertory <chemin>           Arborescence RÉELLE + permissions Unix (SFTP)
  kra ssh-file -p -s <chemin-fichier>  Permissions réelles + analyse du VRAI code source
  kra ssh-sysinfo                      Audit système (OS, services, ports, cron, sudo)
  kra ssh-disconnect                   Ferme la session, efface les identifiants de la mémoire

Complète l'audit HTTP boîte noire (`kra file`/`kra doss`/`kra repertory`) par un
audit boîte blanche quand l'opérateur a un accès SSH légitime au serveur : les
permissions Unix réelles (rwx, uid/gid, SUID/SGID) et le contenu réel du code
remplacent les inférences HTTP, et une analyse statique légère (secrets en dur,
fonctions dangereuses, config debug) tourne sur le VRAI fichier.

`kra ssh-scan` (SSHExposureScanner) est un outil DIFFÉRENT : il ne suppose
AUCUN accès préalable. Il détecte si un service SSH est exposé et mal
configuré (méthodes d'authentification acceptées, algorithmes hérités/faibles,
version avec CVE connues, accès sans authentification) — SANS JAMAIS tenter le
moindre mot de passe. Cohérent avec le reste de WOMA (voir `_exploit_mysql`
dans core/exploiter.py, qui recommande déjà de tester les identifiants par
défaut manuellement plutôt que de les essayer soi-même) : chaque finding
fournit la commande de vérification manuelle EXACTE (souvent via un second
outil indépendant, ex. `ssh-audit`/nmap) pour que l'opérateur écarte lui-même
les faux positifs avant de les inclure dans un rapport de pentest.

⚠️ SÉCURITÉ :
  - Identifiants (mot de passe/passphrase) JAMAIS écrits sur disque : reçus une
    seule fois pour établir la connexion, conservés uniquement dans l'objet
    connexion asyncssh en mémoire process, effacés à la déconnexion.
  - Vérification de la clé d'hôte DÉSACTIVÉE par défaut (aucun known_hosts
    persistant, cohérent avec « jamais stocké ») : l'empreinte du serveur est
    affichée à la connexion pour vérification manuelle par l'opérateur — sans
    ça, un attaquant en position de MITM pourrait usurper le serveur cible.
  - Commandes d'audit système : liste FIXE, en lecture seule, AUCUNE
    interpolation de texte fourni par l'opérateur — élimine tout risque
    d'injection de commande.
  - `kra ssh-scan` ne soumet JAMAIS de mot de passe ni de clé réelle — aucun
    risque de verrouillage de compte (fail2ban, politique de lockout AD/PAM).

⚠️ Usage autorisé uniquement (serveur vous appartenant ou autorisé).
"""

import asyncio
import re
import socket
import stat as stat_module
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import asyncssh

from utils.logger import get_logger
from core.mapper import SiteMapper
from core.cve_lookup import CVELookup

CONNECT_TIMEOUT = 15
COMMAND_TIMEOUT = 10
MAX_FILE_READ = 512_000        # 500 Ko max lus pour l'analyse de code source
MAX_FILE_WRITE = 2_000_000     # 2 Mo max en écriture — prévu pour éditer du texte/config,
                                # pas transférer des fichiers volumineux (voir kra ssh-file -e)
MAX_WALK_ENTRIES = 5000        # garde-fou anti-arborescence infinie/énorme

# ─────────────────────────────────────────────────────────────────────
#  kra ssh-scan — détection d'exposition (CREDENTIAL-FREE, lecture seule)
# ─────────────────────────────────────────────────────────────────────
PROBE_TIMEOUT = 8

# Chiffrement/MAC hérités ou faibles (obsolètes, dépréciés par OpenSSH récent)
_WEAK_CIPHERS = {
    'arcfour', 'arcfour128', 'arcfour256', 'none',
    '3des-cbc', 'des-cbc', 'blowfish-cbc', 'cast128-cbc',
    'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
}
_WEAK_MACS = {'hmac-md5', 'hmac-md5-96', 'hmac-sha1-96', 'none'}
_LEGACY_MACS = {'hmac-sha1'}   # encore répandu, à signaler en LOW plutôt que MEDIUM
_LEGACY_HOST_KEY_ALGOS = {'ssh-rsa', 'ssh-dss'}   # SHA-1 / DSA, dépréciés

# Recherche de CVE par version OpenSSH : voir core/cve_lookup.py — interroge
# la NVD en temps réel (cache 7j, repli hors-ligne restreint si injoignable)
# au lieu d'une liste codée en dur, par nature obsolète.

# Ports SSH alternatifs très courants (durcissement « sécurité par l'obscurité »)
# — toujours sondés en plus de la plage principale, même si hors de son intervalle.
_COMMON_ALT_SSH_PORTS = {22, 222, 2022, 2200, 2202, 2222, 8022, 22022, 22222}

DISCOVERY_PROBE_TIMEOUT = 2   # plus court que PROBE_TIMEOUT : on sonde beaucoup de ports

# Dossiers à ignorer par défaut (bruit volumineux, comme run_local en HTTP)
_SKIP_DIRS = {'node_modules', '.git', 'vendor', '__pycache__', '.svn', '.idea', '.vscode'}

# ─────────────────────────────────────────────────────────────────────
#  Commandes d'audit système — liste FIXE, lecture seule, sans interpolation
# ─────────────────────────────────────────────────────────────────────
_AUDIT_COMMANDS = {
    'os':        ("Système d'exploitation", "cat /etc/os-release 2>/dev/null || uname -a"),
    'kernel':    ("Noyau", "uname -a"),
    'uptime':    ("Uptime / charge", "uptime"),
    'users':     ("Comptes avec shell interactif", "cat /etc/passwd | grep -E '/(bin/)?(ba)?sh$'"),
    'services':  ("Services actifs", "systemctl list-units --type=service --state=running --no-pager 2>/dev/null || service --status-all 2>/dev/null"),
    'ports':     ("Ports en écoute", "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null"),
    'cron_user': ("Crontab utilisateur", "crontab -l 2>/dev/null"),
    'cron_sys':  ("Crontab système", "cat /etc/crontab 2>/dev/null"),
    'sudo':      ("Droits sudo (non-interactif)", "sudo -n -l 2>/dev/null"),
    'webstack':  ("Stack web installée", "which php nginx apache2 httpd mysql psql node 2>/dev/null"),
}

# ─────────────────────────────────────────────────────────────────────
#  Analyse statique légère du code source RÉEL (heuristique, pas un SAST complet)
# ─────────────────────────────────────────────────────────────────────
_SECRET_PATTERNS = [
    (r'AKIA[0-9A-Z]{16}', 'high', "Clé AWS Access Key ID en dur"),
    (r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', 'critical', "Clé privée intégrée dans le fichier"),
    (r'(?i)(db_)?passw(or)?d\s*=\s*["\'][^"\']{3,}["\']', 'high', "Mot de passe en dur dans le code"),
    (r'(?i)api[_-]?key\s*=\s*["\'][^"\']{8,}["\']', 'high', "Clé API en dur dans le code"),
    (r'(?i)secret[_-]?key\s*=\s*["\'][^"\']{8,}["\']', 'high', "Secret en dur dans le code"),
]
_DANGEROUS_FUNCS = [
    (r'\beval\s*\(', 'critical', "Utilisation de eval() — exécution de code arbitraire"),
    (r'\bexec\s*\(', 'high', "Utilisation de exec() — exécution de commande"),
    (r'\bshell_exec\s*\(', 'high', "Utilisation de shell_exec()"),
    (r'\bsystem\s*\(', 'high', "Utilisation de system()"),
    (r'\bpassthru\s*\(', 'high', "Utilisation de passthru()"),
    (r'include(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)', 'critical', "Inclusion de fichier depuis une entrée utilisateur (LFI/RFI)"),
]
_DEBUG_PATTERNS = [
    (r"display_errors\s*=?\s*['\"]?on['\"]?", 'medium', "display_errors activé"),
    (r'APP_DEBUG\s*=\s*true', 'medium', "Mode debug activé (.env)"),
    (r'DEBUG\s*=\s*True', 'medium', "Mode debug activé (settings)"),
]
_SQLI_PATTERNS = [
    (r'(?:mysqli?_query|->query|execute)\s*\([^)]*\.\s*\$_(GET|POST|REQUEST)', 'critical',
     "Requête SQL construite par concaténation avec une entrée utilisateur"),
]


def _finding(severity: str, name: str, evidence: str, solution: str = '', category: str = '',
             manual_check: Optional[str] = None) -> Dict:
    return {
        'severity': severity, 'name': name, 'evidence': evidence,
        'solution': solution, 'category': category, 'manual_check': manual_check,
    }


def _scan_source_content(text: str) -> List[Dict]:
    """Analyse statique légère d'un fichier source réel (lu via SFTP)."""
    findings = []
    for pattern_set, default_solution in (
        (_SECRET_PATTERNS, "Déplacer les secrets dans des variables d'environnement / un coffre-fort (vault), jamais dans le code"),
        (_DANGEROUS_FUNCS, "Éviter ces fonctions sur des entrées non fiables ; whitelister strictement si indispensable"),
        (_DEBUG_PATTERNS, "Désactiver le mode debug/affichage d'erreurs en production"),
        (_SQLI_PATTERNS, "Utiliser des requêtes préparées (paramètres liés), jamais de concaténation SQL"),
    ):
        for pattern, severity, name in pattern_set:
            m = re.search(pattern, text)
            if m:
                line_no = text.count('\n', 0, m.start()) + 1
                findings.append(_finding(
                    severity, name, f"Ligne {line_no} : {m.group(0)[:120]!r}",
                    solution=default_solution, category='source_static_analysis',
                ))
    return findings


def _permission_findings(path: str, mode: int) -> List[Dict]:
    """Findings dérivés des vrais bits de permission Unix (SUID/SGID/world-writable)."""
    findings = []
    if mode & 0o002:
        findings.append(_finding(
            'high', "Fichier accessible en écriture par tous (world-writable)",
            f"Permissions : {stat_module.filemode(mode)} sur {path}",
            solution="Retirer le droit d'écriture pour 'others' (chmod o-w)",
            category='world_writable',
        ))
    if mode & 0o4000:
        findings.append(_finding(
            'critical', "Bit SUID activé — risque d'escalade de privilèges",
            f"Permissions : {stat_module.filemode(mode)} sur {path}",
            solution="Retirer le bit SUID sauf nécessité absolue documentée (chmod u-s)",
            category='suid',
        ))
    if mode & 0o2000:
        findings.append(_finding(
            'high', "Bit SGID activé",
            f"Permissions : {stat_module.filemode(mode)} sur {path}",
            solution="Retirer le bit SGID sauf nécessité documentée (chmod g-s)",
            category='sgid',
        ))
    return findings


_SCHEME_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://')
_IPV6_BRACKET_RE = re.compile(r'^\[([0-9a-fA-F:]+)\](?::(\d+))?$')


def normalize_host_port(raw: str) -> Tuple[str, Optional[int]]:
    """
    Extrait (host, port) d'une saisie TOLÉRANTE. SSH ne connaît pas les URLs,
    mais WOMA en accepte partout ailleurs (kra file/doss/repertory) — un
    opérateur collera donc naturellement une URL ici aussi
    (« https://cible.com/ » au lieu de « cible.com »). Sans ce nettoyage, le
    schéma et le chemin finissent traités comme port/hostname littéraux et la
    résolution DNS échoue silencieusement sur des centaines de sondes.

    Accepte : "host", "host:port", "https://host", "https://host/chemin",
    "https://host:port/chemin", "[::1]:port", une IPv6 nue (sans port).
    """
    s = raw.strip()
    # Ordre important : un éventuel "user@" précède toujours le schéma
    # ("user@https://host"), jamais l'inverse — le retirer AVANT le schéma.
    if '@' in s and s.count('@') == 1 and '/' not in s.split('@', 1)[0]:
        s = s.split('@', 1)[1]                      # userinfo@ éventuel
    s = _SCHEME_RE.sub('', s)                      # http:// https:// ssh:// ...
    s = s.split('/', 1)[0]                          # chemin/query après l'hôte
    s = s.split('?', 1)[0].split('#', 1)[0]

    m = _IPV6_BRACKET_RE.match(s)
    if m:
        return m.group(1), (int(m.group(2)) if m.group(2) else None)

    if s.count(':') == 1:
        host, port_s = s.split(':', 1)
        try:
            return host, int(port_s)
        except ValueError:
            return s, None
    return s, None   # IPv6 nue (multi-':') ou hôte simple : pas de port détecté


class SSHAuditSession:
    """Une connexion SSH active (mémoire process uniquement, jamais persistée)."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.host = ''
        self.port = 22
        self.username = ''
        self.host_key_fingerprint = ''
        self.conn: Optional[asyncssh.SSHClientConnection] = None
        self.sftp: Optional[asyncssh.SFTPClient] = None
        self.logger = get_logger().getChild('SSHAudit').getChild(session_id)
        # Horodatage de dernière utilisation — permet à app.py d'expirer les
        # sessions inactives (une session SSH oubliée ouverte reste sinon
        # accessible indéfiniment à quiconque devine/obtient le ssh_id).
        self.last_used = time.time()

    async def connect(self, host: str, port: int, username: str,
                       password: Optional[str] = None, key_path: Optional[str] = None,
                       passphrase: Optional[str] = None) -> Dict:
        self.host, self.port, self.username = host, port, username
        client_keys = [key_path] if key_path else None
        try:
            self.conn = await asyncssh.connect(
                host, port=port, username=username,
                password=password, client_keys=client_keys, passphrase=passphrase,
                known_hosts=None,   # cf. avertissement sécurité en tête de fichier
                connect_timeout=CONNECT_TIMEOUT,
            )
        except asyncssh.PermissionDenied:
            raise ConnectionError("Authentification refusée (identifiants incorrects).")
        except (asyncssh.Error, OSError) as e:
            raise ConnectionError(f"Connexion impossible à {host}:{port} — {e}")

        # Empreinte de la clé d'hôte, pour vérification manuelle (pas de known_hosts persistant)
        try:
            server_key = self.conn.get_server_host_key()
            self.host_key_fingerprint = server_key.get_fingerprint() if server_key else 'inconnue'
        except Exception:
            self.host_key_fingerprint = 'inconnue'

        self.sftp = await self.conn.start_sftp_client()
        self.logger.info(f"Connecté à {username}@{host}:{port} (empreinte {self.host_key_fingerprint})")
        return {
            'host': host, 'port': port, 'username': username,
            'host_key_fingerprint': self.host_key_fingerprint,
        }

    async def close(self):
        if self.sftp is not None:
            self.sftp.exit()
            try:
                await self.sftp.wait_closed()
            except Exception:
                pass
            self.sftp = None
        if self.conn is not None:
            self.conn.close()
            try:
                await self.conn.wait_closed()
            except Exception:
                pass
            self.conn = None
        self.logger.info("Session SSH fermée, identifiants effacés de la mémoire")

    # ── kra ssh-repertory : arborescence réelle + permissions ───────

    async def list_tree(self, root_path: str, skip: Optional[set] = None,
                         include_hidden: bool = True) -> Dict:
        if self.sftp is None:
            raise ConnectionError("Session SSH non connectée.")
        skip = skip or _SKIP_DIRS

        mapper = SiteMapper(None, self.logger.getChild('tree'))
        perms: Dict[str, Dict] = {}
        n_files = n_dirs = 0
        findings: List[Dict] = []

        root_path = root_path.rstrip('/') or '/'

        async def walk(rel_dir: str):
            nonlocal n_files, n_dirs
            if n_files + n_dirs > MAX_WALK_ENTRIES:
                return
            abs_dir = root_path if not rel_dir else f"{root_path}/{rel_dir}"
            try:
                entries = await self.sftp.readdir(abs_dir)
            except (asyncssh.SFTPError, OSError) as e:
                self.logger.debug(f"readdir {abs_dir}: {e}")
                return
            for entry in entries:
                name = entry.filename
                if name in ('.', '..'):
                    continue
                if not include_hidden and name.startswith('.'):
                    continue
                attrs = entry.attrs
                is_dir = stat_module.S_ISDIR(attrs.permissions) if attrs.permissions else False
                rel_path = f"{rel_dir}/{name}" if rel_dir else name

                if is_dir:
                    if name in skip:
                        continue
                    n_dirs += 1
                    mapper.paths.add('/' + rel_path + '/')
                    await walk(rel_path)
                else:
                    n_files += 1
                    mapper.paths.add('/' + rel_path)
                    mode = attrs.permissions or 0
                    perms[rel_path] = {
                        'mode': stat_module.filemode(mode),
                        'uid': attrs.uid, 'gid': attrs.gid, 'size': attrs.size,
                    }
                    findings.extend(_permission_findings(rel_path, mode))

        await walk('')

        tree = mapper.build_tree()
        root_name = root_path.rstrip('/').split('/')[-1] or root_path
        tree_lines = [root_name + '/']
        tree_lines.extend(mapper.render_tree(tree))

        return {
            'root': root_path,
            'stats': {'directories': n_dirs, 'files': n_files,
                      'truncated': (n_files + n_dirs) > MAX_WALK_ENTRIES},
            'tree_lines': tree_lines,
            'permissions': perms,
            'findings': findings,
        }

    # ── kra ssh-file : permissions réelles + analyse du VRAI code ───

    async def inspect_file(self, path: str, want_perm: bool, want_vuln: bool) -> Dict:
        if self.sftp is None:
            raise ConnectionError("Session SSH non connectée.")
        result: Dict = {'path': path}

        try:
            attrs = await self.sftp.stat(path)
        except (asyncssh.SFTPError, OSError) as e:
            return {'path': path, 'error': f"Fichier introuvable ou inaccessible : {e}"}

        mode = attrs.permissions or 0
        if want_perm:
            result['permissions'] = {
                'mode': stat_module.filemode(mode),
                'uid': attrs.uid, 'gid': attrs.gid, 'size': attrs.size,
                'findings': _permission_findings(path, mode),
            }

        if want_vuln:
            findings = []
            if attrs.size and attrs.size > MAX_FILE_READ:
                findings.append(_finding(
                    'info', "Fichier trop volumineux pour l'analyse statique",
                    f"{attrs.size} octets (limite {MAX_FILE_READ})", category='skipped',
                ))
            else:
                try:
                    async with self.sftp.open(path, 'rb') as f:
                        raw = await f.read(MAX_FILE_READ)
                    text = raw.decode('utf-8', errors='replace')
                    findings.extend(_scan_source_content(text))
                except (asyncssh.SFTPError, OSError) as e:
                    findings.append(_finding('info', "Lecture du contenu impossible", str(e)))
            result['vulnerabilities'] = {'findings': findings}

        return result

    # ── kra ssh-file -e : édition + sauvegarde automatique du contenu original ──
    # ⚠️ SEULE fonctionnalité d'ÉCRITURE de tout WOMA. Choix délibéré, confirmé
    # avec l'opérateur : jamais de PUT/POST HTTP à l'aveugle sur une cible
    # boîte noire (`kra file` reste 100% lecture seule) — l'écriture ne passe
    # QUE par une session SSH déjà authentifiée par l'opérateur lui-même
    # (canal de confiance existant, pas une nouvelle surface d'attaque).
    # Le contenu actuel est TOUJOURS sauvegardé en LOCAL (jamais sur la
    # cible) avant toute écriture, sans exception — seule protection contre
    # une faute de frappe ou un mauvais ciblage sur un fichier de production.

    async def read_file(self, path: str) -> Dict:
        """Lit le contenu brut d'un fichier distant (pour affichage avant édition)."""
        if self.sftp is None:
            raise ConnectionError("Session SSH non connectée.")
        try:
            async with self.sftp.open(path, 'rb') as f:
                raw = await f.read(MAX_FILE_READ)
            return {'path': path, 'content': raw.decode('utf-8', errors='replace'), 'size': len(raw)}
        except (asyncssh.SFTPError, OSError) as e:
            return {'path': path, 'content': None, 'size': 0, 'error': f"Lecture impossible : {e}"}

    async def write_file(self, path: str, new_content: str, backup_dir: str) -> Dict:
        """Écrit `new_content` dans `path` via SFTP, APRÈS avoir sauvegardé le
        contenu ACTUEL en local (jamais sur la cible, jamais optionnel) —
        c'est la seule protection contre une édition irréversible côté
        serveur en cas d'erreur. `backup_dir` : dossier local (machine de
        l'opérateur) où stocker la sauvegarde, fourni par l'appelant."""
        if self.sftp is None:
            raise ConnectionError("Session SSH non connectée.")

        content_bytes = new_content.encode('utf-8')
        if len(content_bytes) > MAX_FILE_WRITE:
            return {
                'path': path, 'success': False,
                'error': (f"Contenu trop volumineux ({len(content_bytes)} octets, limite "
                          f"{MAX_FILE_WRITE}) — kra ssh-file -e est prévu pour éditer des "
                          f"fichiers texte/config, pas transférer des fichiers volumineux."),
            }

        # 1. Sauvegarde OBLIGATOIRE du contenu actuel (avant toute écriture)
        backup_path = None
        original_existed = True
        try:
            async with self.sftp.open(path, 'rb') as f:
                original_bytes = await f.read(MAX_FILE_WRITE)
        except (asyncssh.SFTPError, OSError):
            original_existed = False
            original_bytes = b''

        if original_existed:
            dest_dir = Path(backup_dir)
            dest_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            safe_name = re.sub(r'[^a-zA-Z0-9._-]', '_', path.strip('/')) or 'fichier'
            backup_path = dest_dir / f"{ts}__{self.host}__{safe_name}.bak"
            backup_path.write_bytes(original_bytes)
            self.logger.info(f"💾 Sauvegarde du contenu original avant écriture : {backup_path}")

        # 2. Écriture du nouveau contenu
        try:
            async with self.sftp.open(path, 'wb') as f:
                await f.write(content_bytes)
        except (asyncssh.SFTPError, OSError) as e:
            return {
                'path': path, 'success': False, 'error': f"Écriture échouée : {e}",
                'backup_path': str(backup_path) if backup_path else None,
                'original_existed': original_existed,
            }

        self.logger.info(f"✏️ Fichier écrit : {path} ({len(content_bytes)} octets)")
        return {
            'path': path, 'success': True,
            'backup_path': str(backup_path) if backup_path else None,
            'original_existed': original_existed,
            'original_size': len(original_bytes),
            'new_size': len(content_bytes),
        }

    async def restore_file(self, path: str, backup_path: str) -> Dict:
        """Restaure `path` à partir d'une sauvegarde locale prise par write_file()."""
        if self.sftp is None:
            raise ConnectionError("Session SSH non connectée.")
        src = Path(backup_path)
        if not src.is_file():
            return {'path': path, 'success': False, 'error': f"Sauvegarde introuvable : {backup_path}"}
        content = src.read_bytes()
        try:
            async with self.sftp.open(path, 'wb') as f:
                await f.write(content)
        except (asyncssh.SFTPError, OSError) as e:
            return {'path': path, 'success': False, 'error': f"Restauration échouée : {e}"}
        self.logger.info(f"↩️ Fichier restauré depuis {backup_path} : {path}")
        return {'path': path, 'success': True, 'restored_size': len(content), 'backup_path': str(backup_path)}

    # ── kra ssh-sysinfo : audit système (commandes fixes, lecture seule) ──

    async def run_sysinfo(self) -> Dict:
        if self.conn is None:
            raise ConnectionError("Session SSH non connectée.")
        results = {}
        findings = []
        for key, (label, cmd) in _AUDIT_COMMANDS.items():
            try:
                proc = await self.conn.run(cmd, check=False, timeout=COMMAND_TIMEOUT)
                output = (proc.stdout or '').strip()
                results[key] = {'label': label, 'output': output[:4000], 'exit_status': proc.exit_status}
            except asyncssh.TimeoutError:
                results[key] = {'label': label, 'output': '', 'exit_status': None, 'error': 'timeout'}
            except Exception as e:
                results[key] = {'label': label, 'output': '', 'exit_status': None, 'error': str(e)}

        sudo_out = results.get('sudo', {}).get('output', '')
        if 'NOPASSWD' in sudo_out:
            findings.append(_finding(
                'high', "sudo sans mot de passe (NOPASSWD) configuré",
                sudo_out[:200], solution="Restreindre les règles NOPASSWD aux commandes strictement nécessaires",
                category='sudo_nopasswd',
            ))
        return {'commands': results, 'findings': findings}


class _AuthProbeClient(asyncssh.SSHClient):
    """Client SSH qui décline SYSTÉMATIQUEMENT chaque méthode d'authentification
    proposée — ne soumet donc JAMAIS de mot de passe/clé réel. Le seul but est
    d'observer QUELLES méthodes le serveur propose (le fait que ces callbacks
    soient invoqués prouve que le serveur a offert la méthode), sans jamais
    tenter de s'authentifier réellement."""

    def __init__(self):
        self.offered: set = set()
        self.conn = None

    def connection_made(self, conn):
        self.conn = conn

    def public_key_auth_requested(self):
        self.offered.add('publickey')
        return None   # décline : aucune clé fournie

    def password_auth_requested(self):
        self.offered.add('password')
        return None   # décline : aucun mot de passe fourni

    def kbdint_auth_requested(self):
        self.offered.add('keyboard-interactive')
        return None   # décline : aucune réponse fournie


class SSHExposureScanner:
    """
    `kra ssh-scan` — détecte l'exposition et les faiblesses de configuration
    d'un service SSH, SANS JAMAIS soumettre le moindre identifiant réel.

    Chaque finding porte une commande `manual_check` précise (souvent via un
    second outil indépendant : ssh-audit, nmap NSE) pour que l'opérateur
    vérifie/écarte lui-même les faux positifs avant de les mettre dans un
    rapport — c'est l'opérateur humain qui décide ensuite s'il va plus loin
    (test manuel d'identifiants avec SON autorisation écrite), jamais WOMA.
    """

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('SSHExposureScanner')

    async def _tcp_probe(self, host: str, port: int) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=PROBE_TIMEOUT)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            return False

    async def _grab_banner(self, host: str, port: int, timeout: float = PROBE_TIMEOUT) -> str:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout)
            try:
                data = await asyncio.wait_for(reader.read(256), timeout=timeout)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            return data.decode('utf-8', errors='replace').strip().split('\r\n')[0].split('\n')[0]
        except Exception as e:
            self.logger.debug(f"Bannière {host}:{port} — {e}")
            return ''

    @staticmethod
    def _parse_port_range(spec: str) -> List[int]:
        """Parse '1-1000' ou '22,2222,8022' (ou un mélange) en liste de ports."""
        ports: List[int] = []
        for part in spec.split(','):
            part = part.strip()
            if not part:
                continue
            if '-' in part:
                lo, hi = part.split('-', 1)
                ports.extend(range(int(lo), int(hi) + 1))
            else:
                ports.append(int(part))
        return ports

    async def discover_ssh_ports(self, host: str, port_range: str = "1-1000") -> List[int]:
        """
        Sonde `port_range` + les ports SSH alternatifs courants (2222, 22222...)
        et retourne UNIQUEMENT ceux dont la bannière confirme réellement un
        service SSH (préfixe 'SSH-') — détecte donc aussi SSH déplacé sur un
        port non standard, pas seulement le port 22 « par convention ».
        """
        candidates = set(self._parse_port_range(port_range))
        candidates.update(_COMMON_ALT_SSH_PORTS)

        self.logger.info(f"🔍 Recherche de services SSH sur {host} ({len(candidates)} ports sondés)...")
        sem = asyncio.Semaphore(150)
        found: List[int] = []

        async def probe(port: int):
            async with sem:
                banner = await self._grab_banner(host, port, timeout=DISCOVERY_PROBE_TIMEOUT)
                if banner.startswith('SSH-'):
                    found.append(port)
                    self.logger.info(f"   [+] SSH détecté sur le port {port} : {banner}")

        await asyncio.gather(*[probe(p) for p in sorted(candidates)])
        return sorted(found)

    async def _probe_auth_and_algorithms(self, host: str, port: int) -> Dict:
        """Une seule connexion : découvre les méthodes d'auth offertes, les
        algorithmes négociés (cipher/MAC/clé d'hôte), et si l'auth 'none'
        (aucun identifiant) suffit — sans jamais soumettre de vrai secret."""
        result = {
            'methods': set(), 'none_auth_ok': False,
            'cipher': None, 'mac': None, 'host_key_algo': None,
        }
        probe = _AuthProbeClient()
        try:
            conn = await asyncssh.connect(
                host, port=port, username='woma-audit-probe',
                client_factory=lambda: probe,
                known_hosts=None, connect_timeout=CONNECT_TIMEOUT,
                preferred_auth=['none', 'publickey', 'keyboard-interactive', 'password'],
                x509_trusted_certs=None,
            )
            # Si connect() ne lève PAS d'exception, l'auth 'none' a suffi (grave).
            result['none_auth_ok'] = True
            self._extract_algorithms(conn, result)
            conn.close()
            try:
                await conn.wait_closed()
            except Exception:
                pass
        except asyncssh.PermissionDenied:
            # Attendu : aucun identifiant valide fourni (voulu — on ne teste
            # jamais de vrai secret). Deux sources concordantes pour les
            # méthodes offertes : les callbacks invoqués (probe.offered) ET
            # l'API dédiée get_server_auth_methods() sur la connexion capturée
            # via connection_made(), toujours vivante à ce stade (le KEX a
            # réussi ; seule l'authentification a échoué).
            result['methods'] = set(probe.offered)
            if probe.conn is not None:
                try:
                    result['methods'].update(probe.conn.get_server_auth_methods())
                    self._extract_algorithms(probe.conn, result)
                except Exception:
                    pass
        except (asyncssh.Error, OSError, asyncio.TimeoutError) as e:
            self.logger.debug(f"Probe auth {host}:{port} — {e}")
        return result

    @staticmethod
    def _extract_algorithms(conn, result: Dict):
        try:
            result['cipher'] = conn.get_extra_info('send_cipher')
            result['mac'] = conn.get_extra_info('send_mac')
        except Exception:
            pass
        try:
            key = conn.get_server_host_key()
            if key:
                result['host_key_algo'] = key.get_algorithm()
        except Exception:
            pass

    async def _version_findings(self, host: str, banner: str) -> List[Dict]:
        findings = []
        if not banner:
            return findings
        findings.append(_finding(
            'info', "Bannière SSH exposée", banner,
            solution="Envisager de masquer la version exacte (ex: Banner/VersionAddendum) — protection limitée mais réduit le fingerprinting automatisé",
            category='banner_disclosure',
            manual_check=f"nc -v {host} 22 2>&1 | head -1   # confirmer la bannière",
        ))
        m = re.search(r'OpenSSH[_-](\d+)\.(\d+)', banner)
        if m:
            maj, minr = int(m.group(1)), int(m.group(2))
            version = f"{maj}.{minr}"

            # Recherche de CVE en TEMPS RÉEL (NVD, cache 7j, repli hors-ligne
            # restreint si injoignable) — remplace l'ancienne liste codée en dur.
            try:
                cve_result = await CVELookup(self.logger.getChild('cve')).search('openssh', version)
                for cve in cve_result['cves']:
                    severity = 'high' if (cve.get('cvss') or 0) >= 7.0 else 'medium'
                    findings.append(_finding(
                        severity, f"Version OpenSSH potentiellement vulnérable ({cve['id']})",
                        f"{banner} — {cve['description'][:200]}"
                        + (f" (CVSS {cve['cvss']})" if cve.get('cvss') else ''),
                        solution="Mettre à jour OpenSSH vers la dernière version stable",
                        category='known_cve',
                        manual_check=f"searchsploit openssh {version}   # confirmer l'applicabilité exacte — {cve_result['note']}",
                    ))
            except Exception as e:
                self.logger.debug(f"Recherche CVE OpenSSH {version} échouée : {e}")

            if maj < 8:
                findings.append(_finding(
                    'medium', "Version OpenSSH ancienne (< 8.0)", banner,
                    solution="Mettre à jour vers une version maintenue (correctifs de sécurité)",
                    category='outdated_version',
                    manual_check=f"searchsploit openssh {version}",
                ))
        return findings

    def _auth_findings(self, host: str, port: int, probe: Dict) -> List[Dict]:
        findings = []
        target = f"{host}:{port}"
        if probe['none_auth_ok']:
            findings.append(_finding(
                'critical', "Accès SSH SANS AUCUNE AUTHENTIFICATION (méthode 'none' acceptée)",
                f"La connexion à {target} a réussi sans mot de passe ni clé",
                solution="Vérifier IMMÉDIATEMENT la configuration sshd (PermitEmptyPasswords, PAM) — accès non authentifié au serveur",
                category='no_auth_required',
                manual_check=f"ssh {host} -p {port}   # se connecter sans préciser d'identifiant, observer si l'accès est immédiat",
            ))
        if 'password' in probe['methods']:
            findings.append(_finding(
                'medium', "Authentification par mot de passe activée",
                f"Le serveur {target} propose la méthode 'password'",
                solution="Désactiver PasswordAuthentication dans sshd_config ; n'autoriser que l'authentification par clé",
                category='password_auth_enabled',
                manual_check=f"ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no {host} -p {port}   # confirme que le mot de passe est bien proposé",
            ))
        if 'keyboard-interactive' in probe['methods']:
            findings.append(_finding(
                'low', "Authentification keyboard-interactive activée",
                f"Le serveur {target} propose la méthode 'keyboard-interactive'",
                solution="Souvent utilisée comme alternative au mot de passe (PAM) — s'assurer qu'elle est aussi soumise à une politique de verrouillage",
                category='kbdint_auth_enabled',
                manual_check=f"ssh -o PreferredAuthentications=keyboard-interactive {host} -p {port}",
            ))
        if not probe['methods'] and not probe['none_auth_ok']:
            findings.append(_finding(
                'info', "Méthodes d'authentification non déterminées",
                "Le serveur n'a proposé aucune méthode identifiable lors de la sonde (WAF/fail2ban/config atypique ?)",
                category='auth_methods_unknown',
                manual_check=f"nmap -p {port} --script ssh-auth-methods {host}   # confirmation indépendante via nmap",
            ))
        return findings

    def _algorithm_findings(self, host: str, port: int, probe: Dict) -> List[Dict]:
        findings = []
        target = f"{host}:{port}"
        cipher, mac, host_key_algo = probe['cipher'], probe['mac'], probe['host_key_algo']

        if cipher and cipher.lower() in _WEAK_CIPHERS:
            findings.append(_finding(
                'high', f"Chiffrement faible/hérité négocié : {cipher}", f"Cipher négocié sur {target} : {cipher}",
                solution="Retirer ce chiffrement de la liste Ciphers dans sshd_config (garder aes256-gcm@openssh.com, chacha20-poly1305@openssh.com...)",
                category='weak_cipher',
                manual_check=f"ssh-audit {host} -p {port}   # audit complet des algorithmes (outil dédié, confirmation indépendante)",
            ))
        if mac:
            if mac.lower() in _WEAK_MACS:
                findings.append(_finding(
                    'high', f"MAC faible négocié : {mac}", f"MAC négocié sur {target} : {mac}",
                    solution="Retirer ce MAC de sshd_config (garder hmac-sha2-256-etm@openssh.com ou supérieur)",
                    category='weak_mac',
                    manual_check=f"ssh-audit {host} -p {port}",
                ))
            elif mac.lower() in _LEGACY_MACS:
                findings.append(_finding(
                    'low', f"MAC hérité négocié : {mac}", f"MAC négocié sur {target} : {mac}",
                    solution="Privilégier les variantes *-etm@openssh.com plus récentes",
                    category='legacy_mac',
                    manual_check=f"ssh-audit {host} -p {port}",
                ))
        if host_key_algo and host_key_algo.lower() in _LEGACY_HOST_KEY_ALGOS:
            findings.append(_finding(
                'low', f"Algorithme de clé d'hôte hérité : {host_key_algo}", f"Clé d'hôte négociée sur {target} : {host_key_algo}",
                solution="Régénérer une clé d'hôte ed25519 ou rsa-sha2-256/512 et retirer ssh-rsa/ssh-dss de sshd_config",
                category='legacy_host_key_algo',
                manual_check=f"ssh-audit {host} -p {port}",
            ))
        return findings

    async def scan_port(self, host: str, port: int = 22) -> Dict:
        self.logger.info(f"🔎 Sonde SSH credential-free : {host}:{port}")
        reachable = await self._tcp_probe(host, port)
        if not reachable:
            self.logger.info(f"   [X] {host}:{port} injoignable ou fermé")
            return {'host': host, 'port': port, 'reachable': False, 'findings': []}

        banner = await self._grab_banner(host, port)
        if banner:
            self.logger.info(f"   [+] Bannière : {banner}")

        probe = await self._probe_auth_and_algorithms(host, port)
        if probe['methods']:
            self.logger.info(f"   [+] Méthodes d'authentification offertes : {', '.join(sorted(probe['methods']))}")

        findings = []
        findings.extend(await self._version_findings(host, banner))
        findings.extend(self._auth_findings(host, port, probe))
        findings.extend(self._algorithm_findings(host, port, probe))

        return {
            'host': host, 'port': port, 'reachable': True,
            'banner': banner,
            'auth_methods': sorted(probe['methods']),
            'none_auth_accepted': probe['none_auth_ok'],
            'cipher': probe['cipher'], 'mac': probe['mac'], 'host_key_algorithm': probe['host_key_algo'],
            'findings': findings,
        }

    async def scan(self, host: str, ports: Optional[List[int]] = None,
                    port_range: str = "1-1000") -> Dict:
        """
        Point d'entrée de `kra ssh-scan`. Deux modes :
          - `ports` fourni (port explicite ou --ports=...) : sonde exactement
            cette liste, sans étape de découverte.
          - `ports` absent (usage par défaut, ex: `kra ssh-scan cible.com`) :
            RECHERCHE d'abord tous les accès SSH réellement actifs sur
            `port_range` + les ports alternatifs courants, puis affiche
            chacun d'eux avec son propre audit d'exposition — c'est
            l'objectif de la commande : trouver TOUS les accès SSH exposés,
            pas seulement vérifier un port déjà connu.
        """
        discovered = False
        if not ports:
            ports = await self.discover_ssh_ports(host, port_range)
            discovered = True
            if not ports:
                self.logger.info(f"   [X] Aucun accès SSH détecté sur {host}")
                return {
                    'host': host, 'discovered': True,
                    'ports_scanned': port_range, 'ports_open': [], 'results': [],
                }
            self.logger.info(f"   [+] {len(ports)} accès SSH trouvé(s) : {', '.join(map(str, ports))}")

        results = []
        for port in ports:
            results.append(await self.scan_port(host, port))
        reachable = [r for r in results if r['reachable']]
        return {
            'host': host,
            'discovered': discovered,
            'ports_scanned': ports,
            'ports_open': [r['port'] for r in reachable],
            'results': results,
        }
