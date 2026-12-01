# core/momo_scanner.py
"""
WOMA Mobile Money Integration Scanner — audit des intégrations Orange Money/
MTN MoMo/Wave, PASSIF UNIQUEMENT
=============================================================================
kra momo-scan <url>   Découvre les endpoints d'intégration mobile money
                      (callback/webhook/verify) d'un site marchand — AUCUNE
                      requête ne modifie quoi que ce soit côté cible.

⚠️ CE QUE CE MODULE NE FAIT PAS (par choix délibéré, confirmé avec
l'opérateur) : Orange Money, MTN MoMo et Wave sont des plateformes
PROPRIÉTAIRES FERMÉES — accessibles via USSD ou l'infrastructure du
fournisseur, jamais via le site audité. WOMA ne peut donc PAS et ne doit
PAS tenter de « pirater » ces fournisseurs. La vraie surface d'attaque est
l'INTÉGRATION qu'un site marchand construit AVEC ces API (endpoints de
callback/webhook qui reçoivent les confirmations de paiement).

CE QUE CE MODULE FAIT : découverte credential-free (GET, lecture seule) des
endpoints d'intégration probables, et pour chacun, une CHECKLIST de
vérification manuelle. Il n'envoie JAMAIS de fausse confirmation de
paiement — cela pourrait marquer une VRAIE commande comme payée sur un
site en production (fraude/impact financier réel), une ligne que WOMA ne
franchit jamais automatiquement. C'est à l'opérateur humain, avec une
autorisation écrite explicite couvrant spécifiquement ce test, de le faire
lui-même s'il le juge nécessaire.

⚠️ Usage autorisé uniquement (site vous appartenant ou autorisé).
"""

import re
import random
import string
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import aiohttp

from utils.logger import get_logger

PROBE_TIMEOUT = 6

# (chemin, fournisseur, type) — patterns COURANTS d'intégration, pas une
# liste de vraies routes des fournisseurs (qui n'exposent rien sur ce domaine)
_MOMO_ENDPOINT_PATTERNS = [
    ('/api/momo/callback', 'MTN MoMo', 'callback'),
    ('/api/momo/webhook', 'MTN MoMo', 'callback'),
    ('/momo/callback', 'MTN MoMo', 'callback'),
    ('/momo/notify', 'MTN MoMo', 'callback'),
    ('/mtn/callback', 'MTN MoMo', 'callback'),
    ('/mtn-momo/notify', 'MTN MoMo', 'callback'),
    ('/webhook/momo', 'MTN MoMo', 'callback'),
    ('/api/orange-money/callback', 'Orange Money', 'callback'),
    ('/orange-money/webhook', 'Orange Money', 'callback'),
    ('/om/callback', 'Orange Money', 'callback'),
    ('/orange/notify', 'Orange Money', 'callback'),
    ('/webhook/orange', 'Orange Money', 'callback'),
    ('/api/wave/callback', 'Wave', 'callback'),
    ('/wave/webhook', 'Wave', 'callback'),
    ('/wave/notify', 'Wave', 'callback'),
    ('/webhook/wave', 'Wave', 'callback'),
    ('/payment/callback', 'générique', 'callback'),
    ('/payment/webhook', 'générique', 'callback'),
    ('/payment/notify', 'générique', 'callback'),
    ('/payment/verify', 'générique', 'verify'),
    ('/api/payment/callback', 'générique', 'callback'),
    ('/api/payment/webhook', 'générique', 'callback'),
    ('/api/payment/verify', 'générique', 'verify'),
    ('/checkout/callback', 'générique', 'callback'),
    ('/transaction/verify', 'générique', 'verify'),
    ('/transaction/callback', 'générique', 'callback'),
    ('/api/notifications/payment', 'générique', 'callback'),
]

# Mots-clés dont la présence dans une réponse à un simple GET (sans body de
# paiement) suggèrerait une fuite de données de transaction (numéro de
# téléphone, montant, statut...) — signal de risque, pas une preuve certaine.
_SENSITIVE_LEAK_PATTERNS = re.compile(
    r'"(?:msisdn|phone_?number|amount|transaction_?id|reference|status)"\s*:', re.IGNORECASE)

_CHECKLIST = [
    "La signature HMAC/du fournisseur est-elle vérifiée AVANT de traiter le callback (pas seulement après) ?",
    "Le montant de la transaction est-il revalidé côté serveur contre la commande réelle (pas de confiance au montant transmis) ?",
    "L'identifiant de transaction est-il imprévisible (pas de suite/ID séquentiel énumérable — risque IDOR) ?",
    "Le endpoint est-il accessible en HTTPS uniquement (pas de fallback HTTP qui exposerait la charge utile) ?",
    "Une même notification de paiement ne peut-elle être rejouée qu'une seule fois (protection anti-rejeu) ?",
    "Les numéros de téléphone/montants ne sont-ils PAS journalisés en clair dans des logs accessibles ?",
    "Existe-t-il une limite de tentatives sur toute étape OTP/PIN côté application (pas seulement côté opérateur) ?",
]


def _finding(severity: str, name: str, evidence: str, solution: str = '', category: str = '',
             manual_check: Optional[str] = None) -> Dict:
    return {
        'severity': severity, 'name': name, 'evidence': evidence,
        'solution': solution, 'category': category, 'manual_check': manual_check,
    }


class MobileMoneyScanner:
    """`kra momo-scan` — découverte passive d'intégrations Orange Money/MTN MoMo/Wave."""

    def __init__(self, logger=None):
        self.logger = logger or get_logger().getChild('MobileMoneyScanner')

    async def _fetch(self, url: str) -> Tuple[str, int, Dict]:
        try:
            connector = aiohttp.TCPConnector(ssl=False)
            timeout = aiohttp.ClientTimeout(total=PROBE_TIMEOUT)
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                async with session.get(url, allow_redirects=True) as resp:
                    text = await resp.text(errors='replace')
                    return text, resp.status, dict(resp.headers)
        except Exception as e:
            self.logger.debug(f"GET {url}: {e}")
            return '', 0, {}

    async def _baseline(self, base_url: str) -> Tuple[int, int]:
        """Empreinte d'un chemin aléatoire — anti-faux-positifs (catch-all/soft-404)."""
        rand = 'woma' + ''.join(random.choices(string.ascii_lowercase, k=10))
        text, status, _ = await self._fetch(urljoin(base_url, '/' + rand))
        return status, len(text)

    def _exists(self, status: int, text_len: int, baseline: Tuple[int, int]) -> bool:
        b_status, b_len = baseline
        # GET sur un endpoint de callback attend souvent POST -> 404/405 sont
        # tous deux des signaux d'EXISTENCE (le routeur connaît ce chemin),
        # sauf si le site répond pareil pour TOUT chemin (catch-all).
        if status == 0:
            return False
        if status == b_status and abs(text_len - b_len) <= max(32, int(b_len * 0.02)):
            return False  # indiscernable du bruit de fond (soft-404/catch-all)
        return True

    async def scan(self, base_url: str) -> Dict:
        if not base_url.endswith('/'):
            base_url += '/'
        self.logger.info(f"🔎 Recherche d'endpoints d'intégration mobile money sur {base_url}...")

        baseline = await self._baseline(base_url)
        findings: List[Dict] = []
        discovered: List[Dict] = []

        for path, provider, kind in _MOMO_ENDPOINT_PATTERNS:
            url = urljoin(base_url, path.lstrip('/'))
            text, status, headers = await self._fetch(url)
            if not self._exists(status, len(text), baseline):
                continue

            discovered.append({'path': path, 'provider': provider, 'url': url, 'status': status})
            self.logger.info(f"   [+] Endpoint probable ({provider}) : {path} (HTTP {status})")

            checklist_str = "\n".join(f"  - {c}" for c in _CHECKLIST)
            findings.append(_finding(
                'medium', f"Endpoint d'intégration {provider} détecté : {path}",
                f"Répond en HTTP {status} (type attendu : {kind})",
                solution="Vérifier manuellement chaque point de la checklist ci-dessous avant de considérer l'intégration sûre",
                category='momo_endpoint_discovered',
                manual_check=f"curl -i '{url}'   # puis vérifier manuellement :\n{checklist_str}",
            ))

            if status == 200 and _SENSITIVE_LEAK_PATTERNS.search(text):
                findings.append(_finding(
                    'high', f"Fuite possible de données de transaction sur {path}",
                    f"Un simple GET (sans body de paiement) renvoie des champs ressemblant à des données de transaction sur {url}",
                    solution="S'assurer que ce endpoint n'accepte/ne répond qu'à des requêtes POST authentifiées et signées ; ne jamais renvoyer de données sur GET",
                    category='momo_data_leak',
                    manual_check=f"curl -s '{url}' | head -c 300",
                ))

        if not discovered:
            findings.append(_finding(
                'info', "Aucun endpoint d'intégration mobile money reconnu par nom",
                "Les patterns de chemins courants (callback/webhook/verify) n'ont rien trouvé — "
                "l'intégration existe peut-être sous un chemin personnalisé, ou passe par un "
                "prestataire tiers (agrégateur de paiement) plutôt qu'un endpoint direct sur ce domaine",
                solution="Si ce site accepte des paiements mobile money, localiser manuellement le endpoint de callback (souvent visible dans la configuration du compte marchand Orange/MTN/Wave) et appliquer la checklist ci-dessous",
                category='momo_none_found',
                manual_check="\n".join(f"  - {c}" for c in _CHECKLIST),
            ))

        return {
            'base_url': base_url,
            'endpoints_discovered': discovered,
            'findings': findings,
        }
