# config/settings.py
import os
import yaml
import json
from typing import Dict, Any
from pathlib import Path
from dotenv import load_dotenv

from core.exceptions import ConfigError
from config.paths import (
    DATA_DIR, CONFIG_DIR, PAYLOADS_DIR, OUTPUT_DIR, REPORTS_DIR, LOGS_DIR, ENV_FILE,
)

# Charger les variables d'environnement (mode Desktop : .env du dossier de
# données de l'installation ; mode Web : recherche standard, inchangée)
if ENV_FILE is not None:
    load_dotenv(ENV_FILE)
else:
    load_dotenv()

# ===== CHEMINS =====
# Tous les chemins viennent de config/paths.py (source unique). BASE_DIR est
# la racine des DONNÉES de l'installation : c'est elle qui sert à résoudre les
# chemins relatifs d'écriture (output/…). En mode Web, c'est la racine du
# projet, comme avant ; en mode Desktop, le dossier utilisateur du système.
BASE_DIR = DATA_DIR

# Créer les dossiers de données nécessaires (jamais les dossiers de
# ressources : ils peuvent être en lecture seule, ex. C:\Program Files)
for directory in [CONFIG_DIR, OUTPUT_DIR, REPORTS_DIR, LOGS_DIR]:
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass

def load_yaml_config(filepath: Path) -> Dict[str, Any]:
    """Charge un fichier YAML de configuration"""
    if not filepath.exists():
        # Ne pas lever d'erreur, juste retourner un dict vide
        return {}
    
    with open(filepath, 'r', encoding='utf-8') as f:
        try:
            config = yaml.safe_load(f)
            return config if config else {}
        except yaml.YAMLError as e:
            print(f"⚠️ Erreur YAML {filepath}: {e}")
            return {}

def merge_configs(base: Dict, override: Dict) -> Dict:
    """Fusionne deux configurations récursivement"""
    result = base.copy()
    
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = merge_configs(result[key], value)
        else:
            result[key] = value
    
    return result

def load_config(config_path: str = None) -> Dict[str, Any]:
    """
    Charge la configuration complète de WOMA
    """
    
    # Configuration par défaut avec chemins absolus
    default_config = {
        "auth": {
            # Authentification de l'interface web — WOMA peut lancer des scans
            # réels contre des tiers et manipuler des sessions SSH actives :
            # sans ce garde-fou, quiconque atteint l'interface (le serveur
            # écoute par défaut en 0.0.0.0) peut l'utiliser comme rebond
            # d'attaque ou lire les rapports/loot d'un autre opérateur.
            "enabled": True,
            "username": "kra",
            "password_hash": "",   # généré au premier lancement si vide, jamais en clair
        },
        "proxy": {
            # Par défaut, WOMA anonymise via Tor. L'utilisateur désactive s'il le souhaite.
            "enabled": True,
            "http": "",
            "https": "",
            "socks": "socks5://127.0.0.1:9050",   # Tor service (Tor Browser : 9150, auto-détecté)
            "fail_closed": True,                    # proxy injoignable → bloquer (ne jamais fuiter l'IP)
            "authentication": {
                "username": "",
                "password": "",
                "always_use": False
            }
        },
        # Mode d'anonymat sélectionnable (voir core/anonymity.py).
        #   tor    : réseau Tor (défaut) — pays de sortie + rotation possibles ;
        #   proxy  : un proxy SOCKS5/HTTP fourni par l'utilisateur (VPS, commercial) ;
        #   ssh    : tunnel SSH dynamique vers SON serveur (sortie = IP du serveur) ;
        #   chain  : cascade de plusieurs proxys, ou rotation d'un pool par requête ;
        #   direct : aucune anonymisation (IP réelle exposée).
        # Rétro-compatible : si absent, le mode est déduit de proxy.enabled/socks.
        "anonymity": {
            "mode": "tor",
            "exit_country": "",        # code ISO (ex. "FR") pour Tor et la cohérence pays
            "rotate_per_scan": False,  # Tor : nouveau circuit avant chaque scan
            "coherence": True,         # aligner langue/fuseau/GPS sur le pays de sortie
            "ssh": {                   # mode "ssh" : tunnel dynamique vers VOTRE serveur
                "host": "", "port": 22, "username": "",
                "key_path": "", "password": "",  # password lu depuis le .env en prod
                "local_port": 0        # 0 = port local automatique
            },
            "chain": {                 # mode "chain"
                "urls": [],            # ["socks5://h1:p1", "http://h2:p2", ...]
                "strategy": "cascade"  # "cascade" (toutes en série) ou "rotate" (une par requête)
            }
        },
        "update": {                    # Mise à jour automatique (mode Desktop)
            "enabled": True,
            "check_on_start": True,    # vérifier au démarrage et proposer la mise à jour
            # Manifeste publié sur le site officiel (JSON : version, url, sha256, size, notes)
            "manifest_url": "https://woma.kraaxiom.site/telechargements/latest.json"
        },
        "network": {
            "source_ip": "auto",
            "spoof_ip": False,  # Désactiver le spoofing par défaut sur Windows
            "spoofed_ip": "10.0.0.1",
            "interface": "eth0",
            "dns": "8.8.8.8, 1.1.1.1",
            "mac_address": "00:11:22:33:44:55"
        },
        "browser": {
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "platform": "Win64",
            "viewport": "1920x1080",
            "languages": "fr-FR, fr;q=0.9, en-US;q=0.8",
            "timezone": "Africa/Algiers",
            "color_depth": 24,
            "device_memory": 8
        },
        "gps": {
            "spoofed": True,
            "lat": "36.7538",
            "lon": "3.0588",
            "accuracy": 10,
            "country": "DZ",
            "city": "Algiers",
            "timezone": "Africa/Algiers"
        },
        "tls": {
            "ciphers": "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384",
            "curves": "X25519,P-256,P-384",
            "versions": ["TLSv1.2", "TLSv1.3"]
        },
        "tcp": {
            "ttl": 64,
            "window_size": 65535,
            "mtu": 1500,
            "init_seq_num": "random"
        },
        "request": {
            "rate_limit": 50,
            # timeout/retry relevés (8s/1 -> 12s/2) : un circuit Tor est plus lent et
            # parfois temporairement capricieux qu'une connexion directe — avec retry=1,
            # un seul aléa réseau suffisait à faire échouer TOUTE une requête (GET, backups...)
            # sans aucune deuxième chance sur un nouveau circuit.
            "timeout": 12,
            "retry": 2,
            "threads": 20,
            "jitter": False,
            "jitter_min": 100,
            "jitter_max": 300,
            "random_delay": False
        },
        "output": {
            "logLevel": "INFO",
            "format": "HTML",
            "path": str(REPORTS_DIR),  # Chemin absolu
            "verbose": False,
            "log_real_info": False,
            "lang": "fr"  # Langue par défaut des rapports (fr/en) — surchargeable via `kra run <cible> --lang=en`
        },
        "scan": {
            "profile": "normal",
            "stealth_delay": 2000,
            "max_depth": 3,
            "follow_redirects": True,
            "respect_robots": True
        },
        # Session d'audit AUTHENTIFIÉ (audit des zones protégées par connexion).
        # Désactivé par défaut : aucun changement de comportement.
        # IMPORTANT — anonymat : les cookies/en-têtes d'authentification ne sont
        # envoyés QU'À l'hôte audité (scope_host) ; jamais à un autre domaine
        # (ex. redirection vers un tiers), pour ne pas fuiter la session.
        # La session n'est JAMAIS écrite dans les rapports ni les journaux.
        "scan_auth": {
            "enabled": False,
            # Hôte (ou domaine) de la cible auquel la session s'applique.
            # Vide = déduit de la cible au lancement du scan.
            "scope_host": "",
            # Cookie de session fourni par l'auditeur (chaîne « nom=valeur; nom2=valeur2 »).
            "cookies": "",
            # En-têtes d'authentification supplémentaires (ex. {"Authorization": "Bearer ..."}).
            "headers": {},
            # True : conserver les cookies renvoyés par la cible (vrai cookie jar)
            # pour une connexion par formulaire (étape suivante). False : envoyer
            # seulement le cookie fourni ci-dessus, sans rien mémoriser.
            "keep_jar": False
        },
        "server": {
            "user_agent": "random",
            "headers": ""
        },
        "cleanup": {
            # Efface automatiquement les données sensibles après chaque audit.
            # Conserve les rapports et cartographies (livrables). Réécriture aléatoire.
            "auto_cleanup": True,
            "auto_categories": ["loot", "logs"],   # + cookies du shell (en mémoire)
            "auto_secure": True
        }
    }
    
    # Charger identity.yaml si disponible
    identity_path = CONFIG_DIR / "identity.yaml"
    if identity_path.exists():
        identity_config = load_yaml_config(identity_path)
        if identity_config:
            default_config = merge_configs(default_config, identity_config)
    
    # Charger network.yaml si disponible
    network_path = CONFIG_DIR / "network.yaml"
    if network_path.exists():
        network_config = load_yaml_config(network_path)
        if network_config:
            default_config = merge_configs(default_config, network_config)
    
    # Surcharger avec les variables d'environnement
    proxy_user = os.getenv("PROXY_USERNAME")
    proxy_pass = os.getenv("PROXY_PASSWORD")
    # WOMA_PROXY_SOCKS : utile en conteneur Docker, où Tor tourne dans un
    # sidecar séparé (voir docker-compose.yml) — "127.0.0.1" à l'intérieur
    # du conteneur WOMA ne désigne PAS le même hôte que le sidecar Tor.
    proxy_socks = os.getenv("WOMA_PROXY_SOCKS")

    if proxy_user:
        default_config["proxy"]["authentication"]["username"] = proxy_user
    if proxy_pass:
        default_config["proxy"]["authentication"]["password"] = proxy_pass
    if proxy_socks:
        default_config["proxy"]["socks"] = proxy_socks
    
    # Ajouter les chemins (en string pour JSON)
    default_config["paths"] = {
        "base": str(BASE_DIR),
        "config": str(CONFIG_DIR),
        "payloads": str(PAYLOADS_DIR),
        "output": str(OUTPUT_DIR),
        "reports": str(REPORTS_DIR),
        "logs": str(LOGS_DIR)
    }
    
    pass
    
    return default_config

def validate_config(config: Dict[str, Any]) -> bool:
    """Valide que la configuration est correcte"""
    
    # Vérifier les sections obligatoires
    required_sections = ["proxy", "network", "browser", "gps", "request", "output"]
    for section in required_sections:
        if section not in config:
            print(f"⚠️ Section manquante: {section}")
            return False
    
    # Vérifier les chemins
    output_path = Path(config["output"]["path"])
    try:
        output_path.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"⚠️ Erreur création dossier output: {e}")
    
    return True

def save_config(config: Dict[str, Any], filepath: str = None):
    """Sauvegarde la configuration courante"""
    if not filepath:
        filepath = CONFIG_DIR / "identity.yaml"
    
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            yaml.dump(config, f, default_flow_style=False, allow_unicode=True)
        print(f"✅ Configuration sauvegardée: {filepath}")
    except Exception as e:
        print(f"⚠️ Erreur sauvegarde config: {e}")