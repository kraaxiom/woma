# core/report_signer.py
"""
WOMA Report Signer — horodatage + signature cryptographique des rapports
===========================================================================
Chaîne de preuve pour un rapport de pentest : SHA-256 du contenu +
signature Ed25519 (clé générée localement à la première utilisation,
JAMAIS transmise) + horodatage UTC. Permet de prouver après coup qu'un
rapport n'a pas été modifié depuis sa génération par CETTE installation
de WOMA — utile pour un client, un assureur, ou une procédure judiciaire.

  kra report-verify <fichier>   Vérifie la signature d'un rapport

La clé privée reste sur la machine de l'opérateur (config/signing_key/) —
elle n'est jamais incluse dans les rapports ni transmise nulle part. Le
fichier `<rapport>.sig.json` généré à côté du rapport contient le hash, la
signature et le chemin de la clé PUBLIQUE (partageable pour vérification
par un tiers, sans jamais exposer la clé privée).
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from utils.logger import get_logger
from config.paths import SIGNING_KEY_DIR

# Clé propre à chaque installation (dossier de données, jamais dans un build)
KEY_DIR = SIGNING_KEY_DIR
PRIVATE_KEY_FILE = KEY_DIR / "woma_ed25519_private.pem"
PUBLIC_KEY_FILE = KEY_DIR / "woma_ed25519_public.pem"


class ReportSigner:
    """Signe et vérifie les rapports WOMA (SHA-256 + Ed25519 + horodatage UTC)."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('ReportSigner')
        self._ensure_keypair()

    def _ensure_keypair(self):
        KEY_DIR.mkdir(parents=True, exist_ok=True)
        if not PRIVATE_KEY_FILE.exists():
            priv = Ed25519PrivateKey.generate()
            PRIVATE_KEY_FILE.write_bytes(priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
            pub_bytes = priv.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            PUBLIC_KEY_FILE.write_bytes(pub_bytes)
            self.logger.info(f"🔑 Nouvelle paire de clés de signature de rapports générée : {PUBLIC_KEY_FILE}")

    def _load_private_key(self) -> Ed25519PrivateKey:
        return serialization.load_pem_private_key(PRIVATE_KEY_FILE.read_bytes(), password=None)

    def sign_file(self, file_path: str) -> Dict:
        """Signe un rapport existant. Écrit <file_path>.sig.json à côté."""
        path = Path(file_path)
        content = path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        priv = self._load_private_key()
        signature = priv.sign(bytes.fromhex(digest))

        meta = {
            'file': path.name,
            'sha256': digest,
            'signature_ed25519': signature.hex(),
            'signed_at_utc': datetime.now(timezone.utc).isoformat(),
            'public_key_file': str(PUBLIC_KEY_FILE),
        }
        sig_path = path.with_name(path.name + '.sig.json')
        sig_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding='utf-8')
        self.logger.info(f"🔏 Rapport signé : {sig_path.name}")
        return meta

    def verify_file(self, file_path: str) -> Dict:
        """Vérifie la signature d'un rapport contre son .sig.json."""
        path = Path(file_path)
        sig_path = path.with_name(path.name + '.sig.json')
        if not sig_path.exists():
            return {'valid': False, 'reason': f"Aucun fichier de signature trouvé ({sig_path.name})"}

        try:
            meta = json.loads(sig_path.read_text(encoding='utf-8'))
        except Exception as e:
            return {'valid': False, 'reason': f"Fichier de signature illisible : {e}"}

        if not path.exists():
            return {'valid': False, 'reason': "Le rapport signé est introuvable"}

        actual_digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual_digest != meta.get('sha256'):
            return {
                'valid': False,
                'reason': "Le contenu du rapport a changé depuis sa signature (empreinte SHA-256 différente) — intégrité compromise",
                'expected_sha256': meta.get('sha256'), 'actual_sha256': actual_digest,
            }

        pub_key_file = Path(meta.get('public_key_file', PUBLIC_KEY_FILE))
        if not pub_key_file.exists():
            return {'valid': False, 'reason': f"Clé publique introuvable : {pub_key_file}"}

        try:
            pub = serialization.load_pem_public_key(pub_key_file.read_bytes())
            pub.verify(bytes.fromhex(meta['signature_ed25519']), bytes.fromhex(meta['sha256']))
        except InvalidSignature:
            return {'valid': False, 'reason': "Signature cryptographique invalide — le rapport ou la signature a été altéré"}
        except Exception as e:
            return {'valid': False, 'reason': f"Erreur de vérification : {e}"}

        return {
            'valid': True, 'sha256': actual_digest,
            'signed_at_utc': meta.get('signed_at_utc'),
            'public_key_file': str(pub_key_file),
        }
