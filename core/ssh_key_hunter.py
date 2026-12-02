# core/ssh_key_hunter.py
"""
WOMA — Chasse aux clés SSH exposées (perspective attaquant, lecture seule).

Objectif : découvrir, AVANT un attaquant, les clés SSH privées accessibles via
la surface web d'une cible. Un attaquant qui met la main sur une clé privée peut
se connecter en SSH au serveur ; c'est l'une des fuites les plus graves.

Ce module se met « dans la peau » de l'attaquant mais reste STRICTEMENT NON
INTRUSIF : il ne fait que des requêtes GET de lecture et ne tente JAMAIS de se
connecter en SSH avec une clé trouvée (détection + rapport uniquement).

Il cherche :
- les clés privées déposées à des chemins web courants (.ssh/id_rsa, id_ed25519,
  sauvegardes .bak/.old/~, clés serveur .key/.pem…) ;
- un répertoire .ssh listé (listing de répertoire activé) ;
- les clés privées EMBARQUÉES dans le HTML de la page ou dans les bundles JS ;
- les fichiers d'information SSH exposés (authorized_keys, known_hosts, config).

Chaque clé trouvée est validée (vrai bloc PEM/OpenSSH), son empreinte SHA-256 est
calculée et on indique si elle est chiffrée (protégée par passphrase) ou NON. La
clé est affichée EN ENTIER dans le constat, accompagnée de la marche à suivre
pour se connecter en SSH : c'est un outil d'audit offensif autorisé — un attaquant
verrait exactement la même chose, donc rien n'est masqué (cela ne concerne que
des audits sur vos propres systèmes ou avec autorisation écrite).

Trafic via le client HTTP de WOMA (Tor/proxy si l'anonymat est actif).
"""

import base64
import hashlib
import re
import struct
from typing import Dict, List, Tuple
from urllib.parse import urljoin, urlparse

from modules.base import Vulnerability, Severity
from core.secure_http_client import SecureHTTPClient

# Bornes de politesse (nombre de requêtes et taille lue).
_MAX_SCRIPTS = 12
_MAX_BYTES = 256 * 1024

# Chemins web courants où une clé privée peut traîner (déploiement bâclé,
# copie du dossier personnel, sauvegarde oubliée dans la racine web…).
_KEY_PATHS = [
    '.ssh/id_rsa', '.ssh/id_dsa', '.ssh/id_ecdsa', '.ssh/id_ed25519',
    '.ssh/id_rsa.bak', '.ssh/id_rsa.old', '.ssh/id_rsa~', '.ssh/id_rsa.pem',
    'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
    'id_rsa.bak', 'id_rsa.old', 'id_rsa.txt', 'id_rsa.key',
    'server.key', 'server.pem', 'private.key', 'private.pem',
    'privatekey.pem', 'key.pem', 'deploy.key', 'deploy_key',
    'backup/id_rsa', 'keys/id_rsa', 'ssh/id_rsa', '.ssh/identity',
]

# Fichiers SSH d'information (pas des clés privées, mais fuite utile à un attaquant).
_INFO_PATHS = [
    ('.ssh/authorized_keys', 'authorized_keys'),
    ('.ssh/known_hosts', 'known_hosts'),
    ('.ssh/config', 'config SSH'),
    ('authorized_keys', 'authorized_keys'),
]

# Bloc de clé privée (PEM ou OpenSSH), capturé en entier pour analyse.
_PRIV_BLOCK = re.compile(
    r'-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----'
    r'(.*?)'
    r'-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |)PRIVATE KEY-----',
    re.DOTALL)

# Signature d'une clé PUBLIQUE SSH (authorized_keys / known_hosts).
_PUB_KEY = re.compile(r'(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\w+)\s+[A-Za-z0-9+/=]{20,}')

# Détection d'un listing de répertoire (Apache/Nginx autoindex).
_DIR_LISTING = re.compile(r'<title>Index of /|Directory listing for|<h1>Index of', re.IGNORECASE)


def _analyze_key(block_header: str, body: str) -> Dict:
    """Analyse un bloc de clé privée : type, chiffrement, empreinte SHA-256.
    `block_header` est le mot entre BEGIN et PRIVATE KEY (ex. 'RSA ', 'OPENSSH ').
    `body` est le contenu base64 entre les deux marqueurs."""
    kind = (block_header or '').strip() or 'PEM'
    encrypted = None
    # Empreinte stable du contenu (sert à dédoublonner et à tracer la clé).
    fp = hashlib.sha256(body.strip().encode('utf-8', 'ignore')).hexdigest()

    # 1) PEM hérité (OpenSSL) : ligne « Proc-Type: 4,ENCRYPTED ».
    if 'Proc-Type:' in body and 'ENCRYPTED' in body:
        encrypted = True
    # 2) PKCS#8 explicitement chiffré.
    if kind == 'ENCRYPTED':
        encrypted = True

    # 3) Format OpenSSH : décoder l'en-tête pour lire le nom du chiffre.
    if kind == 'OPENSSH' and encrypted is None:
        try:
            raw = base64.b64decode(re.sub(r'\s+', '', body), validate=False)
            if raw.startswith(b'openssh-key-v1\x00'):
                off = len(b'openssh-key-v1\x00')
                clen = struct.unpack('>I', raw[off:off + 4])[0]
                off += 4
                cipher = raw[off:off + clen].decode('ascii', 'ignore')
                encrypted = (cipher != 'none')
        except Exception:
            encrypted = None

    # 4) PEM hérité (RSA/EC/DSA/PKCS#8 simple) sans « Proc-Type: ENCRYPTED » :
    #    il n'est pas chiffré.
    if encrypted is None and kind in ('RSA', 'EC', 'DSA', 'PEM'):
        encrypted = False

    return {'type': kind, 'encrypted': encrypted, 'fingerprint': fp[:32]}


class SSHKeyHunter:
    def __init__(self, config: Dict):
        self.config = config
        self.http = SecureHTTPClient(config)

    async def hunt(self, url: str) -> Dict:
        try:
            if not url.lower().startswith(('http://', 'https://')):
                url = 'https://' + url
            base = url if url.endswith('/') else url.rsplit('/', 1)[0] + '/'
            # Racine de l'hôte (les clés traînent souvent à la racine web).
            parsed = urlparse(url)
            root = f"{parsed.scheme}://{parsed.netloc}/"

            vulns: List[Vulnerability] = []
            seen_fp = set()      # empreintes déjà signalées (anti-doublon)

            # 1) Clés privées embarquées dans la page et ses scripts.
            try:
                html, status, _ = await self.http.get(url)
            except Exception:
                html, status = '', 0
            if html and status < 400:
                self._scan_text(url, html[:_MAX_BYTES], vulns, seen_fp, inline=True)
                srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
                fetched = 0
                for src in srcs:
                    if fetched >= _MAX_SCRIPTS:
                        break
                    full = urljoin(url, src)
                    try:
                        body, st, _ = await self.http.get(full)
                        fetched += 1
                        if st < 400 and body:
                            self._scan_text(full, body[:_MAX_BYTES], vulns, seen_fp, inline=True)
                    except Exception:
                        continue

            # 2) Clés déposées à des chemins web courants (racine + chemin courant).
            tested = set()
            for prefix in (root, base):
                for path in _KEY_PATHS:
                    target = urljoin(prefix, path)
                    if target in tested:
                        continue
                    tested.add(target)
                    try:
                        body, st, _ = await self.http.get(target)
                    except Exception:
                        continue
                    if st < 400 and body:
                        self._scan_text(target, body[:_MAX_BYTES], vulns, seen_fp, inline=False)

            # 3) Listing du répertoire .ssh (autoindex activé).
            for prefix in (root, base):
                ssh_dir = urljoin(prefix, '.ssh/')
                if ssh_dir in tested:
                    continue
                tested.add(ssh_dir)
                try:
                    body, st, _ = await self.http.get(ssh_dir)
                except Exception:
                    continue
                if st < 400 and body and _DIR_LISTING.search(body):
                    vulns.append(Vulnerability(
                        id="SSHKEY-DIR-LISTING",
                        name="Répertoire .ssh listé publiquement",
                        description="Le dossier .ssh est accessible et son contenu est listé "
                                    "(listing de répertoire activé) : un attaquant peut y repérer "
                                    "et télécharger directement les clés et fichiers SSH.",
                        severity=Severity.HIGH, cvss=7.5, url=ssh_dir,
                        category='exposed_ssh_dir', confidence=0.9,
                        evidence="Listing de répertoire actif sur .ssh/",
                        solution="Interdire l'accès web au dossier .ssh (règle serveur) et "
                                 "désactiver le listing de répertoire (Options -Indexes).",
                    ))

            # 4) Fichiers d'information SSH exposés (authorized_keys, known_hosts…).
            for prefix in (root, base):
                for path, label in _INFO_PATHS:
                    target = urljoin(prefix, path)
                    if target in tested:
                        continue
                    tested.add(target)
                    try:
                        body, st, _ = await self.http.get(target)
                    except Exception:
                        continue
                    if st < 400 and body and _PUB_KEY.search(body):
                        vulns.append(Vulnerability(
                            id="SSHKEY-INFO-EXPOSED",
                            name=f"Fichier SSH exposé : {label}",
                            description=f"Le fichier SSH « {label} » est accessible via le web. "
                                        "Il révèle les comptes autorisés et des serveurs de "
                                        "confiance : information précieuse pour un attaquant.",
                            severity=Severity.MEDIUM, cvss=5.3, url=target,
                            category='exposed_ssh_info', confidence=0.85,
                            evidence=f"{label} accessible (contient des clés publiques SSH).",
                            solution="Interdire l'accès web aux fichiers SSH et sortir le dossier "
                                     ".ssh de la racine web.",
                        ))

            summary = {s.value: 0 for s in Severity}
            for v in vulns:
                summary[v.severity.value] += 1
            return {
                'url': url,
                'paths_tested': len(tested),
                'vulnerabilities': vulns,
                'summary': summary,
            }
        finally:
            await self.http.close()

    def _scan_text(self, src_url: str, text: str, vulns: List[Vulnerability],
                   seen_fp: set, inline: bool) -> None:
        """Cherche des blocs de clé privée dans `text` et ajoute un constat par
        clé réelle trouvée. `inline` distingue une clé embarquée dans du code
        (HTML/JS) d'un fichier de clé directement servi."""
        for m in _PRIV_BLOCK.finditer(text):
            header, body = m.group(1), m.group(2)
            full_block = m.group(0).strip()      # clé privée complète (telle qu'exposée)
            info = _analyze_key(header, body)
            fp = info['fingerprint']
            if fp in seen_fp:
                continue
            seen_fp.add(fp)

            enc = info['encrypted']
            if enc is False:
                sev, cvss, conf = Severity.CRITICAL, 9.8, 0.95
                enc_txt = "NON chiffrée (utilisable telle quelle)"
                sol = ("Révoquer immédiatement cette clé, en générer une nouvelle, retirer le "
                       "fichier de la zone accessible et sortir les clés de la racine web.")
                enc_hint = ("La clé est en clair : connexion immédiate dès que l'utilisateur et "
                            "le port SSH sont corrects (aucune passphrase).")
            elif enc is True:
                sev, cvss, conf = Severity.HIGH, 7.5, 0.9
                enc_txt = "chiffrée (protégée par passphrase, mais exposée)"
                sol = ("Retirer la clé de la zone accessible et la régénérer : une clé chiffrée "
                       "exposée reste attaquable par force brute sur la passphrase.")
                enc_hint = ("La clé est chiffrée : une passphrase est requise. Elle reste attaquable "
                            "hors ligne par dictionnaire (ssh2john cle_trouvee > hash ; john hash).")
            else:
                sev, cvss, conf = Severity.HIGH, 8.1, 0.85
                enc_txt = "chiffrement indéterminé"
                sol = "Retirer la clé de la zone accessible, vérifier si elle est chiffrée, la régénérer."
                enc_hint = "Chiffrement non déterminé : tester une connexion directe, sinon passphrase."

            host = urlparse(src_url).hostname or '<hote>'
            where = "embarquée dans le code livré" if inline else "servie directement via le web"
            note_host = (" (hôte SSH potentiellement différent de l'hôte web)"
                         if inline else "")

            # Mode d'emploi complet de la connexion SSH avec la clé trouvée.
            howto = (
                "— Connexion SSH avec cette clé —\n"
                "1) Enregistrer la clé ci-dessus dans un fichier, ex. cle_trouvee\n"
                "2) chmod 600 cle_trouvee\n"
                f"3) ssh -i cle_trouvee <utilisateur>@{host}{note_host}\n"
                "   Utilisateurs fréquents à tester : root, ubuntu, admin, deploy, git, ec2-user\n"
                "   Port non standard éventuel : ssh -i cle_trouvee -p <port> <utilisateur>@" + host + "\n"
                f"4) {enc_hint}\n"
                "   (Audit autorisé uniquement — sur vos systèmes ou avec autorisation écrite.)"
            )

            evidence = (
                f"Clé {info['type']} {enc_txt} — empreinte SHA-256 : {fp}\n\n"
                "— Clé privée trouvée (contenu intégral) —\n"
                f"{full_block}\n\n"
                f"{howto}"
            )

            vulns.append(Vulnerability(
                id=f"SSHKEY-PRIVATE-{fp[:8].upper()}",
                name=f"Clé privée SSH exposée ({info['type']}, {enc_txt})",
                description=f"Une clé privée SSH ({info['type']}) est {where}. Un attaquant qui "
                            "la récupère peut se connecter en SSH au serveur. "
                            "C'est l'une des expositions les plus critiques.",
                severity=sev, cvss=cvss, url=src_url,
                category='exposed_ssh_private_key', confidence=conf,
                evidence=evidence,
                payload=full_block,          # clé complète, pour rejouer l'exploitation
                solution=sol,
                metadata={'private_key': full_block, 'fingerprint': fp,
                          'encrypted': enc, 'key_type': info['type'],
                          'ssh_host': host, 'connect_howto': howto},
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/",
                    "https://cwe.mitre.org/data/definitions/522.html",
                ],
            ))
