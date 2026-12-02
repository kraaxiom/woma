# core/github_audit.py
"""
WOMA — Audit de sécurité d'un dépôt GitHub (public ou privé).

Se met dans la peau d'un attaquant qui épluche un dépôt pour y trouver de quoi
compromettre un système : secrets exposés (clés d'API, mots de passe, clés
privées), fichiers sensibles versionnés par erreur (.env, dumps SQL, clés), et
motifs de code dangereux. Le dépôt est cloné en lecture seule dans un dossier
temporaire isolé, analysé, puis supprimé.

- Dépôt PUBLIC : clonage et analyse automatiques.
- Dépôt PRIVÉ : nécessite un jeton d'accès personnel GitHub (PAT), lu depuis le
  paramètre fourni ou la variable d'environnement GITHUB_TOKEN (.env). Le jeton
  n'est JAMAIS journalisé ni renvoyé dans la réponse, ni inscrit dans les logs
  Git (il est passé à Git mais retiré de toute sortie).

Sécurité du module lui-même : aucun code du dépôt cloné n'est exécuté. Les
fichiers sont lus par Python ; les hooks Git sont désactivés au clonage ; le
jeton est injecté dans l'URL distante sans apparaître dans les messages.
"""

import asyncio
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from modules.base import Vulnerability, Severity
# Réutilise les signatures de secrets déjà éprouvées côté client.
from core.secret_scanner import _KNOWN, _GENERIC, _entropy, _mask

# Bornes (mémoire / temps).
_CLONE_TIMEOUT = 120          # secondes max pour le clonage
_CLONE_DEPTH = 80             # profondeur d'historique récupérée
_MAX_FILE_BYTES = 1024 * 1024  # on ignore les fichiers > 1 Mo
_MAX_FILES = 6000             # plafond de fichiers analysés
_MAX_FINDINGS = 400           # plafond de constats
_HISTORY_MAX_BYTES = 3 * 1024 * 1024  # taille max du diff d'historique analysé

# Extensions binaires / non pertinentes : on ne les lit pas.
_SKIP_EXT = {
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.svg',
    '.woff', '.woff2', '.ttf', '.eot', '.otf', '.mp3', '.mp4', '.avi',
    '.mov', '.zip', '.gz', '.tar', '.7z', '.rar', '.pdf', '.exe', '.dll',
    '.so', '.dylib', '.class', '.jar', '.wasm', '.min.js', '.map',
}

# Fichiers sensibles qui ne devraient jamais être versionnés.
_SENSITIVE_FILES = [
    (re.compile(r'(^|/)\.env(\.|$)', re.I), 'Fichier .env (variables d\'environnement)', 'critical'),
    (re.compile(r'(^|/)id_rsa$|(^|/)id_dsa$|(^|/)id_ecdsa$|(^|/)id_ed25519$', re.I), 'Clé privée SSH', 'critical'),
    (re.compile(r'\.pem$|\.ppk$|\.p12$|\.pfx$', re.I), 'Clé / certificat privé', 'critical'),
    (re.compile(r'(^|/)\.git-credentials$', re.I), 'Identifiants Git stockés', 'critical'),
    (re.compile(r'(^|/)\.npmrc$|(^|/)\.pypirc$', re.I), 'Jeton de dépôt de paquets', 'high'),
    (re.compile(r'(^|/)wp-config\.php$', re.I), 'Configuration WordPress', 'high'),
    (re.compile(r'(^|/)credentials(\.json|\.yml|\.yaml)?$', re.I), 'Fichier d\'identifiants', 'high'),
    (re.compile(r'\.(sql|dump)$|(^|/)dump\.', re.I), 'Dump / sauvegarde de base de données', 'high'),
    (re.compile(r'(^|/)service-account.*\.json$|(^|/).*firebase.*\.json$', re.I), 'Compte de service cloud', 'high'),
    (re.compile(r'(^|/)\.htpasswd$', re.I), 'Fichier .htpasswd', 'high'),
    (re.compile(r'\.(bak|old|orig|save|swp)$|~$', re.I), 'Fichier de sauvegarde', 'medium'),
    (re.compile(r'(^|/)\.aws/credentials$|(^|/)\.ssh/config$', re.I), 'Configuration de secret local', 'high'),
]

# Motifs de code dangereux (haute valeur, faible bruit).
_CODE_PATTERNS = [
    (re.compile(r'\beval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', re.I),
     'Exécution de code sur entrée utilisateur (eval)', 'critical', 0.8),
    (re.compile(r'\b(?:system|exec|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST)', re.I),
     'Exécution de commande système sur entrée utilisateur', 'critical', 0.8),
    (re.compile(r'(?:query|exec|execute)\s*\(\s*["\'][^"\']*["\']\s*\.\s*\$', re.I),
     'Requête SQL construite par concaténation (injection SQL probable)', 'high', 0.6),
    (re.compile(r'\bmd5\s*\(\s*\$(?:pass|pwd|password|mdp)', re.I),
     'Mot de passe haché en MD5 (obsolète)', 'medium', 0.6),
    (re.compile(r'(?:DEBUG|APP_DEBUG)\s*[:=]\s*(?:true|1)\b', re.I),
     'Mode debug activé dans la configuration', 'low', 0.5),
    (re.compile(r'verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0|false)', re.I),
     'Vérification TLS désactivée', 'medium', 0.6),
]

_SEV = {'low': Severity.LOW, 'medium': Severity.MEDIUM, 'high': Severity.HIGH,
        'critical': Severity.CRITICAL}
_CVSS = {'low': 3.1, 'medium': 5.3, 'high': 7.5, 'critical': 9.3}

_GITHUB_RE = re.compile(
    r'^(?:https?://github\.com/|git@github\.com:)?([\w.\-]+)/([\w.\-]+?)(?:\.git)?/?$', re.I)


def parse_repo(spec: str) -> Optional[Tuple[str, str]]:
    """Normalise une référence de dépôt → (owner, repo) ou None si invalide."""
    spec = (spec or '').strip()
    m = _GITHUB_RE.match(spec)
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    # Garde-fou : pas de caractères inattendus (injection d'argument).
    if not re.fullmatch(r'[\w.\-]+', owner) or not re.fullmatch(r'[\w.\-]+', repo):
        return None
    return owner, repo


class GitHubAuditor:
    def __init__(self, config: Dict):
        self.config = config

    def _token(self, provided: Optional[str]) -> Optional[str]:
        """Jeton PAT : priorité au paramètre, sinon variable d'environnement."""
        tok = (provided or '').strip()
        if tok:
            return tok
        return (os.getenv('GITHUB_TOKEN') or os.getenv('WOMA_GITHUB_TOKEN') or '').strip() or None

    async def audit(self, repo_spec: str, token: Optional[str] = None,
                    history: bool = True) -> Dict:
        parsed = parse_repo(repo_spec)
        if not parsed:
            return {'error': 'Dépôt invalide. Format attendu : owner/repo ou URL GitHub.'}
        owner, repo = parsed
        tok = self._token(token)

        tmp = tempfile.mkdtemp(prefix='woma_gh_')
        dest = Path(tmp) / 'repo'
        try:
            clone_url = (f"https://{tok}@github.com/{owner}/{repo}.git" if tok
                         else f"https://github.com/{owner}/{repo}.git")
            ok, err = await self._clone(clone_url, str(dest))
            if not ok:
                # err est déjà expurgé de tout jeton.
                hint = (" (dépôt privé : vérifiez le jeton d'accès)" if not tok
                        else " (jeton invalide ou droits insuffisants ?)")
                return {'error': f"Clonage impossible : {err}{hint}", 'repo': f"{owner}/{repo}"}

            vulns: List[Vulnerability] = []
            files_scanned = self._scan_tree(dest, vulns)
            if history:
                await self._scan_history(str(dest), vulns)

            # Dédoublonnage (catégorie + preuve).
            vulns = self._dedup(vulns)[:_MAX_FINDINGS]
            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'repo': f"{owner}/{repo}",
                'private': bool(tok),
                'files_scanned': files_scanned,
                'history_scanned': history,
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ------------------------------------------------------------------ #
    #  Clonage (hooks désactivés, jeton expurgé des messages)
    # ------------------------------------------------------------------ #
    async def _clone(self, clone_url: str, dest: str) -> Tuple[bool, str]:
        if not shutil.which('git'):
            return False, "Git n'est pas installé sur ce poste."
        args = ['git', '-c', 'core.hooksPath=', '-c', 'advice.detachedHead=false',
                'clone', '--quiet', f'--depth={_CLONE_DEPTH}', '--single-branch',
                clone_url, dest]
        try:
            proc = await asyncio.create_subprocess_exec(
                *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': 'echo'})
            try:
                _, stderr = await asyncio.wait_for(proc.communicate(), timeout=_CLONE_TIMEOUT)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except Exception:
                    pass
                return False, "délai de clonage dépassé."
            if proc.returncode == 0:
                return True, ''
            msg = (stderr or b'').decode('utf-8', 'ignore').strip()
            return False, self._sanitize(msg, clone_url)[:200] or 'erreur Git.'
        except Exception as e:
            return False, type(e).__name__

    @staticmethod
    def _sanitize(msg: str, clone_url: str) -> str:
        """Retire tout jeton éventuel des messages d'erreur Git."""
        msg = re.sub(r'https://[^@\s/]+@github\.com', 'https://github.com', msg)
        msg = re.sub(r'(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{10,}', '[jeton masqué]', msg)
        msg = re.sub(r'github_pat_[0-9A-Za-z_]{10,}', '[jeton masqué]', msg)
        return msg

    # ------------------------------------------------------------------ #
    #  Analyse de l'arbre de fichiers
    # ------------------------------------------------------------------ #
    def _scan_tree(self, root: Path, vulns: List[Vulnerability]) -> int:
        scanned = 0
        seen = set()
        for path in root.rglob('*'):
            if len(vulns) >= _MAX_FINDINGS or scanned >= _MAX_FILES:
                break
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel.startswith('.git/') or '/.git/' in rel:
                continue

            # 1) Nom de fichier sensible (quel que soit le contenu).
            for rx, label, sev in _SENSITIVE_FILES:
                if rx.search(rel):
                    vulns.append(Vulnerability(
                        id="GH-SENSITIVE-FILE",
                        name=f"Fichier sensible versionné : {label}",
                        description=f"Le dépôt contient « {rel} » ({label}). Ce type de fichier "
                                    "ne devrait jamais être versionné : il expose des secrets ou "
                                    "des données de configuration.",
                        severity=_SEV[sev], cvss=_CVSS[sev], url=rel,
                        category='repo_sensitive_file', confidence=0.85,
                        evidence=f"Fichier présent dans le dépôt : {rel}",
                        solution="Retirer le fichier du dépôt et de l'historique (git filter-repo), "
                                 "l'ajouter au .gitignore, et révoquer tout secret qu'il contenait.",
                    ))
                    break

            # 2) Contenu : secrets + motifs de code.
            try:
                if path.suffix.lower() in _SKIP_EXT:
                    continue
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding='utf-8', errors='ignore')
            except Exception:
                continue
            scanned += 1
            self._scan_content(rel, text, vulns, seen)
        return scanned

    def _scan_content(self, rel: str, text: str, vulns: List[Vulnerability], seen: set) -> None:
        # a) Secrets à préfixe connu.
        for label, rx, sev in _KNOWN:
            for m in rx.finditer(text):
                val = m.group(1) if m.groups() else m.group(0)
                key = ('secret', label, _mask(val))
                if key in seen:
                    continue
                seen.add(key)
                s = sev if sev in _SEV else 'high'
                vulns.append(Vulnerability(
                    id=f"GH-SECRET-{label.replace(' ', '-').upper()}",
                    name=f"Secret exposé dans le dépôt : {label}",
                    description=f"Un secret de type « {label} » est présent dans le code "
                                f"versionné ({rel}).",
                    severity=_SEV[s], cvss=_CVSS[s], url=rel,
                    category='repo_exposed_secret', confidence=0.9,
                    evidence=f"{label} dans {rel} : {_mask(val)}",
                    solution="Révoquer et régénérer ce secret immédiatement ; le retirer du code "
                             "et de l'historique ; le charger depuis une variable d'environnement.",
                ))
                if len(vulns) >= _MAX_FINDINGS:
                    return

        # b) Motif générique « secret = valeur » filtré par entropie.
        for m in _GENERIC.finditer(text):
            name_part, val = m.group(1), m.group(2)
            if _entropy(val) < 3.5 or re.fullmatch(r'[\d.\-_/]+', val):
                continue
            if val.lower() in ('your_api_key', 'changeme', 'xxxxxxxxxxxx', 'null',
                               'undefined', 'example', 'placeholder', 'secret', 'password'):
                continue
            key = ('generic', name_part.lower(), _mask(val))
            if key in seen:
                continue
            seen.add(key)
            vulns.append(Vulnerability(
                id="GH-SECRET-GENERIC",
                name="Secret potentiel codé en dur dans le dépôt",
                description=f"Une valeur de forte entropie est affectée à « {name_part} » "
                            f"dans {rel} : secret probable codé en dur.",
                severity=Severity.MEDIUM, cvss=5.3, url=rel,
                category='repo_secret_generic', confidence=0.5,
                evidence=f"{name_part} = {_mask(val)} dans {rel}",
                solution="Vérifier s'il s'agit d'un vrai secret ; si oui, le révoquer et le sortir "
                         "du code vers une variable d'environnement.",
            ))
            if len(vulns) >= _MAX_FINDINGS:
                return

        # c) Motifs de code dangereux.
        for rx, label, sev, conf in _CODE_PATTERNS:
            m = rx.search(text)
            if not m:
                continue
            key = ('code', label, rel)
            if key in seen:
                continue
            seen.add(key)
            vulns.append(Vulnerability(
                id="GH-CODE-" + re.sub(r'[^A-Z]+', '-', label.upper())[:24].strip('-'),
                name=f"Motif de code à risque : {label}",
                description=f"Le code de {rel} contient un motif potentiellement dangereux : {label}.",
                severity=_SEV[sev], cvss=_CVSS[sev], url=rel,
                category='repo_code_pattern', confidence=conf,
                evidence=f"{rel} : {m.group(0)[:80]}",
                solution="Revoir ce passage : valider/assainir les entrées, utiliser des requêtes "
                         "préparées, un hachage moderne (Argon2id), et désactiver le debug en production.",
            ))
            if len(vulns) >= _MAX_FINDINGS:
                return

    # ------------------------------------------------------------------ #
    #  Analyse de l'historique (secrets effacés mais toujours présents)
    # ------------------------------------------------------------------ #
    async def _scan_history(self, repo_dir: str, vulns: List[Vulnerability]) -> None:
        try:
            proc = await asyncio.create_subprocess_exec(
                'git', '-C', repo_dir, 'log', '-p', '--no-color',
                f'-n{_CLONE_DEPTH}', '--', '.',
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            try:
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except Exception:
                    pass
                return
        except Exception:
            return
        diff = (out or b'')[:_HISTORY_MAX_BYTES].decode('utf-8', 'ignore')
        seen = set()
        for label, rx, sev in _KNOWN:
            for m in rx.finditer(diff):
                val = m.group(1) if m.groups() else m.group(0)
                key = (label, _mask(val))
                if key in seen:
                    continue
                seen.add(key)
                s = sev if sev in _SEV else 'high'
                vulns.append(Vulnerability(
                    id=f"GH-HISTORY-{label.replace(' ', '-').upper()}",
                    name=f"Secret présent dans l'historique Git : {label}",
                    description=f"Un secret de type « {label} » apparaît dans l'historique des "
                                "commits. Même s'il a été retiré depuis, il reste récupérable par "
                                "quiconque clone le dépôt.",
                    severity=_SEV[s], cvss=_CVSS[s], url=f"(historique Git)",
                    category='repo_history_secret', confidence=0.85,
                    evidence=f"{label} trouvé dans un diff d'historique : {_mask(val)}",
                    solution="Révoquer le secret ; réécrire l'historique (git filter-repo / BFG) "
                             "pour l'effacer définitivement, puis forcer la mise à jour du dépôt.",
                ))
                if len(vulns) >= _MAX_FINDINGS:
                    return

    @staticmethod
    def _dedup(vulns: List[Vulnerability]) -> List[Vulnerability]:
        seen, out = set(), []
        for v in vulns:
            key = (v.category, v.url, v.evidence)
            if key in seen:
                continue
            seen.add(key)
            out.append(v)
        return out
