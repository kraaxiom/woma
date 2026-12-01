# core/exceptions.py
"""
Gestionnaire d'exceptions personnalisées pour WOMA
Version: Production 1.0
"""

class WOMAException(Exception):
    """Exception de base pour WOMA"""
    def __init__(self, message: str, code: int = 1000):
        self.message = message
        self.code = code
        super().__init__(message)

class ConfigError(WOMAException):
    """Erreur de configuration"""
    def __init__(self, message: str):
        super().__init__(f"Erreur de configuration: {message}", code=1001)

class ModuleNotFoundError(WOMAException):
    """Module non trouvé"""
    def __init__(self, module_id: str):
        super().__init__(f"Module non trouvé: {module_id}", code=1002)

class TargetError(WOMAException):
    """Erreur liée à la cible"""
    def __init__(self, message: str):
        super().__init__(f"Erreur cible: {message}", code=1003)

class NetworkError(WOMAException):
    """Erreur réseau"""
    def __init__(self, message: str):
        super().__init__(f"Erreur réseau: {message}", code=1004)

class ProxyError(NetworkError):
    """Erreur de proxy"""
    def __init__(self, message: str):
        super().__init__(f"Erreur proxy: {message}")
        self.code = 1005

class TimeoutError(NetworkError):
    """Timeout dépassé"""
    def __init__(self, message: str = "Timeout dépassé"):
        super().__init__(message)
        self.code = 1006

class RateLimitError(NetworkError):
    """Limite de taux dépassée"""
    def __init__(self, message: str = "Rate limit dépassé"):
        super().__init__(message)
        self.code = 1007

class ScannerError(NetworkError):
    """Erreur de scanner (nmap, nuclei, etc.)"""
    def __init__(self, message: str):
        super().__init__(f"Erreur scanner: {message}")
        self.code = 1015

class AuthenticationError(WOMAException):
    """Erreur d'authentification"""
    def __init__(self, message: str):
        super().__init__(f"Erreur d'authentification: {message}", code=1008)

class PayloadError(WOMAException):
    """Erreur de payload"""
    def __init__(self, message: str):
        super().__init__(f"Erreur de payload: {message}", code=1009)

class ValidationError(WOMAException):
    """Erreur de validation"""
    def __init__(self, message: str):
        super().__init__(f"Erreur de validation: {message}", code=1010)

class ReportError(WOMAException):
    """Erreur de génération de rapport"""
    def __init__(self, message: str):
        super().__init__(f"Erreur de rapport: {message}", code=1011)

class DatabaseError(WOMAException):
    """Erreur de base de données"""
    def __init__(self, message: str):
        super().__init__(f"Erreur base de données: {message}", code=1012)

class AnonymizationError(WOMAException):
    """Erreur d'anonymisation"""
    def __init__(self, message: str):
        super().__init__(f"Erreur d'anonymisation: {message}", code=1013)

class ModuleExecutionError(WOMAException):
    """Erreur lors de l'exécution d'un module"""
    def __init__(self, module_id: str, message: str):
        super().__init__(f"Erreur d'exécution du module {module_id}: {message}", code=1014)

# Mapping des codes d'erreur
ERROR_CODES = {
    1000: "Erreur générale",
    1001: "Erreur de configuration",
    1002: "Module non trouvé",
    1003: "Erreur cible",
    1004: "Erreur réseau",
    1005: "Erreur proxy",
    1006: "Timeout",
    1007: "Rate limit",
    1008: "Erreur d'authentification",
    1009: "Erreur de payload",
    1010: "Erreur de validation",
    1011: "Erreur de rapport",
    1012: "Erreur base de données",
    1013: "Erreur d'anonymisation",
    1014: "Erreur d'exécution de module",
    1015: "Erreur scanner"
}

def get_error_message(code: int) -> str:
    """Retourne le message d'erreur correspondant au code"""
    return ERROR_CODES.get(code, "Erreur inconnue")