# modules/base.py
"""
Base Module pour tous les modules WOMA
OWASP WSTG v4.2 - Architecture de base
"""

from abc import ABC, abstractmethod
from typing import List, Dict, Optional
from dataclasses import dataclass, field
from enum import Enum

from utils.logger import get_logger


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class _Vulnerability:
    """Représentation complète d'une vulnérabilité OWASP (classe interne)"""
    id: str
    name: str
    description: str
    severity: Severity
    cvss: float
    url: str
    # Champs de base
    parameter: Optional[str] = None
    payload: Optional[str] = None
    evidence: Optional[str] = None
    solution: Optional[str] = None
    references: Optional[List[str]] = None
    cve: Optional[str] = None
    status_code: Optional[int] = None
    category: Optional[str] = None
    # Contexte d'injection (XSS, SQLi, etc.)
    context: Optional[str] = None
    # Informations sur les frameworks/technos
    fingerprint: Optional[Dict] = None
    framework_name: Optional[str] = None
    framework_version: Optional[str] = None
    confidence: Optional[float] = None
    # Points d'entrée découverts
    entry_points: Optional[Dict] = None
    # Informations de workflow (business logic)
    workflow: Optional[str] = None
    step: Optional[int] = None
    # Statut de confirmation
    confirmed: bool = False
    # Instructions de vérification manuelle
    manual_check: Optional[Dict] = None
    # URL découverte (info modules)
    url_found: Optional[str] = None
    # Type de vulnérabilité (pour les vérifications manuelles)
    type: Optional[str] = None
    # Métadonnées supplémentaires (champs spécifiques au module)
    metadata: Optional[Dict] = None

    def to_dict(self) -> Dict:
        """Convertit la vulnérabilité en dictionnaire JSON-sérialisable"""
        d = {}
        for k, v in self.__dict__.items():
            if v is None:
                continue
            if isinstance(v, Severity):
                d[k] = v.value
            elif isinstance(v, list):
                d[k] = v
            else:
                d[k] = v
        return d


# Champs valides du dataclass Vulnerability
_VULN_VALID_FIELDS = {f.name for f in _Vulnerability.__dataclass_fields__.values()}


def Vulnerability(**kwargs) -> '_Vulnerability':
    """Constructeur flexible qui ignore les champs inconnus (compatibilité modules)"""
    valid = {k: v for k, v in kwargs.items() if k in _VULN_VALID_FIELDS}
    extra = {k: v for k, v in kwargs.items() if k not in _VULN_VALID_FIELDS}
    if extra and 'metadata' not in valid:
        valid['metadata'] = extra
    return _Vulnerability(**valid)


# Alias pour isinstance checks: isinstance(v, VulnerabilityType)
VulnerabilityType = _Vulnerability


class BaseModule(ABC):
    """
    Classe de base abstraite pour tous les modules WOMA.
    Tous les modules doivent hériter de cette classe.
    """

    def __init__(self, target: str, config: Dict):
        self.target = target
        self.config = config
        self.results: List[Vulnerability] = []
        self.name = "Base Module"
        self.wstg_id = "WSTG-XXX"
        self.description = "Description par défaut"

        # Alias pour la compatibilite avec les modules existants
        # Les modules peuvent utiliser self.vulnerabilities OU self.results
        self.vulnerabilities = self.results

        self.logger = get_logger().getChild(self.__class__.__name__)

        try:
            from core.secure_http_client import SecureHTTPClient
            self.http = SecureHTTPClient(config)
        except Exception as e:
            self.logger.error(f"Erreur initialisation HTTP client: {e}")
            self.http = None

    async def looks_found(self, url: str, status: int, text: str) -> bool:
        """Vrai si `status`/`text` correspondent à une VRAIE ressource et non
        un soft-404 (page d'erreur perso renvoyant 200, routage catch-all,
        etc.). À utiliser SYSTÉMATIQUEMENT à la place d'un `if status == 200`
        nu dès qu'un module en déduit qu'un fichier/dossier/endpoint existe
        — voir core/soft_404.py pour l'algorithme (calibrage 404 mis en cache
        par cible, partagé entre tous les modules d'un même scan)."""
        if self.http is None:
            return status == 200
        try:
            from core.soft_404 import get_baseline
            baseline = await get_baseline(self.http, self.target)
            return baseline.looks_found(status, text)
        except Exception:
            self.logger.debug("Calibrage soft-404 indisponible, repli sur statut brut")
            return status == 200

    @abstractmethod
    async def scan(self) -> List[Vulnerability]:
        """Mode scan — Détection des vulnérabilités"""
        pass

    @abstractmethod
    async def exploit(self) -> List[Vulnerability]:
        """Mode exploitation — Confirmation des vulnérabilités"""
        pass

    async def run(self, mode: str = "scan") -> List[Vulnerability]:
        """Exécute le module selon le mode demandé"""
        try:
            if mode == "scan":
                return await self.scan()
            elif mode == "exploit":
                return await self.exploit()
            else:
                scan_results = await self.scan()
                exploit_results = await self.exploit()
                return scan_results + exploit_results
        finally:
            if self.http is not None and hasattr(self.http, 'close'):
                await self.http.close()

    def add_vulnerability(self, vuln: Vulnerability):
        """Ajoute une vulnérabilité à la liste des résultats"""
        self.results.append(vuln)
        self.logger.info(f"  [!] Vulnérabilité: {vuln.name} [{vuln.severity.value.upper()}]")

    def _log_info(self, msg: str):
        self.logger.info(msg)

    def _log_error(self, msg: str):
        self.logger.error(msg)

    def _log_debug(self, msg: str):
        self.logger.debug(msg)

    def _log_warning(self, msg: str):
        self.logger.warning(msg)
