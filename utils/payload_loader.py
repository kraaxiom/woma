# utils/payload_loader.py
"""
WOMA Payload Loader - Intelligent payload loading
Version: Production 1.0
"""

import os
import json
from pathlib import Path
from typing import List, Dict, Optional
import random

from utils.logger import get_logger
from config.paths import PAYLOADS_DIR

logger = get_logger()

# Cache des payloads
_payload_cache = {}

def load_payloads(filename: str) -> List[str]:
    """
    Charge une liste de payloads depuis un fichier
    """
    if filename in _payload_cache:
        return _payload_cache[filename]
    
    payloads = []
    
    # Chemins possibles
    paths = [
        PAYLOADS_DIR / filename,
        Path('/etc/woma/payloads') / filename,
        Path.home() / '.woma' / 'payloads' / filename
    ]
    
    for path in paths:
        if path.exists():
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            payloads.append(line)
                logger.debug(f"Loaded {len(payloads)} payloads from {path}")
                break
            except Exception as e:
                logger.warning(f"Failed to load payloads from {path}: {e}")
    
    _payload_cache[filename] = payloads
    return payloads

def load_payloads_json(filename: str) -> Dict:
    """
    Charge des payloads depuis un fichier JSON
    """
    cache_key = f"{filename}_json"
    if cache_key in _payload_cache:
        return _payload_cache[cache_key]
    
    paths = [
        PAYLOADS_DIR / filename,
        Path('/etc/woma/payloads') / filename,
        Path.home() / '.woma' / 'payloads' / filename
    ]
    
    for path in paths:
        if path.exists():
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                logger.debug(f"Loaded JSON payloads from {path}")
                _payload_cache[cache_key] = data
                return data
            except Exception as e:
                logger.warning(f"Failed to load JSON payloads from {path}: {e}")
    
    return {}

def get_random_payload(filename: str) -> Optional[str]:
    """
    Retourne un payload aléatoire
    """
    payloads = load_payloads(filename)
    if payloads:
        return random.choice(payloads)
    return None

def get_payloads_by_type(payload_type: str) -> List[str]:
    """
    Retourne les payloads par type
    """
    mapping = {
        'xss': 'xss.txt',
        'sqli': 'sqli.txt',
        'lfi': 'lfi.txt',
        'rfi': 'rfi.txt',
        'cmd': 'command_injection.txt',
        'ldap': 'ldap_injection.txt',
        'xml': 'xml_injection.txt',
        'ssi': 'ssi_injection.txt',
        'xpath': 'xpath_injection.txt',
        'cors': 'cors.txt',
        'csrf': 'csrf.txt',
        'open_redirect': 'open_redirect.txt',
        'path_traversal': 'path_traversal.txt'
    }
    
    filename = mapping.get(payload_type)
    if filename:
        return load_payloads(filename)
    return []

def load_all_payloads() -> Dict[str, List[str]]:
    """
    Charge tous les payloads disponibles
    """
    payload_dir = PAYLOADS_DIR
    all_payloads = {}
    
    if payload_dir.exists():
        for file in payload_dir.glob('*.txt'):
            name = file.stem
            all_payloads[name] = load_payloads(file.name)
    
    return all_payloads