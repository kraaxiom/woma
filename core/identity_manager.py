# core/identity_manager.py
import json
import random
from typing import Dict, List
from datetime import datetime

class IdentityManager:
    """
    Gère l'identité complète utilisée pour les scans.
    Change périodiquement l'identité pour éviter la détection.
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.current_identity = None
        self.identity_history = []
        self.rotation_interval = 3600  # 1 heure
        self.last_rotation = datetime.now()
        
    def rotate_identity(self):
        """Change l'identité utilisée"""
        if self._should_rotate():
            self.identity_history.append(self.current_identity)
            self.current_identity = self._generate_new_identity()
            self.last_rotation = datetime.now()
    
    def _should_rotate(self) -> bool:
        """Vérifie s'il faut changer d'identité"""
        if not self.current_identity:
            return True
        elapsed = (datetime.now() - self.last_rotation).seconds
        return elapsed > self.rotation_interval
    
    def _generate_new_identity(self) -> Dict:
        """Génère une nouvelle identité complète"""
        return {
            'ip': self._random_ip(),
            'user_agent': self._random_user_agent(),
            'gps': self._random_gps(),
            'timezone': self._random_timezone(),
            'language': self._random_language(),
            'timestamp': datetime.now().isoformat()
        }
    
    def _random_ip(self) -> str:
        """Génère une IP aléatoire (pour X-Forwarded-For)"""
        return f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
    
    def _random_user_agent(self) -> str:
        """Génère un User-Agent aléatoire"""
        agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        ]
        return random.choice(agents)
    
    def _random_gps(self) -> Dict:
        """Génère des coordonnées GPS aléatoires"""
        return {
            'lat': round(random.uniform(-90, 90), 4),
            'lon': round(random.uniform(-180, 180), 4),
            'accuracy': random.randint(5, 50)
        }
    
    def _random_timezone(self) -> str:
        """Timezone aléatoire"""
        zones = ["Europe/Paris", "Africa/Algiers", "America/New_York", "Asia/Tokyo"]
        return random.choice(zones)
    
    def _random_language(self) -> str:
        """Langue aléatoire"""
        langs = ["fr-FR,fr;q=0.9", "en-US,en;q=0.8", "ar-DZ,ar;q=0.9,fr;q=0.7"]
        return random.choice(langs)
    
    def get_current_identity(self) -> Dict:
        """Retourne l'identité courante"""
        self.rotate_identity()
        return self.current_identity