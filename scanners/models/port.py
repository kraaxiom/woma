# scanners/models/port.py
"""
Modèles pour le scanner de ports
Version: Production 1.0
"""

from dataclasses import dataclass
from typing import Optional, List, Dict
from enum import Enum

class PortState(Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNFILTERED = "unfiltered"
    UNKNOWN = "unknown"

class ServiceProtocol(Enum):
    TCP = "tcp"
    UDP = "udp"
    SCTP = "sctp"

@dataclass
class Port:
    """Représentation d'un port"""
    port: int
    protocol: ServiceProtocol
    state: PortState
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    cpe: Optional[str] = None
    confidence: float = 1.0
    target: Optional[str] = None
    ip: Optional[str] = None
    
    def get_manual_verification_commands(self) -> List[Dict]:
        """Retourne les commandes de vérification manuelle"""
        commands = []
        
        # Commande de base
        commands.append({
            'title': f"Vérifier le port {self.port}",
            'command': f"nc -zv {self.target or 'localhost'} {self.port}",
            'explanation': "Test de connexion TCP",
            'steps': [
                "1. Exécuter la commande",
                "2. Observer la réponse",
                "3. Vérifier si le port est ouvert"
            ]
        })
        
        # Commandes spécifiques au service
        if self.service == 'ssh':
            commands.append({
                'title': "Vérifier SSH",
                'command': f"ssh -p {self.port} root@{self.target or 'localhost'}",
                'explanation': "Tentative de connexion SSH"
            })
        elif self.service == 'http':
            commands.append({
                'title': "Vérifier HTTP",
                'command': f"curl -I http://{self.target or 'localhost'}:{self.port}",
                'explanation': "Récupération des en-têtes HTTP"
            })
        
        return commands