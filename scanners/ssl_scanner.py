# scanners/ssl_scanner.py
"""
WOMA SSL Scanner - SSL/TLS analysis
Version: Production 1.0
"""

import asyncio
import subprocess
import re
import json
import tempfile
import os
from typing import List, Dict, Optional
from dataclasses import dataclass

from utils.logger import LoggerMixin
from core.exceptions import ScannerError

@dataclass
class Certificate:
    """Informations sur le certificat"""
    subject: Dict[str, str]
    issuer: Dict[str, str]
    not_before: str
    not_after: str
    serial: str
    fingerprint: str
    key_size: int
    signature_algorithm: str

@dataclass
class Protocol:
    """Protocole TLS supporté"""
    name: str
    enabled: bool
    weak: bool

@dataclass
class Cipher:
    """Suite de chiffrement"""
    name: str
    strength: str  # weak, medium, strong
    kex: str
    enc: str
    mac: str

class SSLScanner(LoggerMixin):
    """
    Scanner SSL/TLS utilisant testssl.sh
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.testssl_path = self._find_testssl()
        
    def _find_testssl(self) -> str:
        """Trouve le chemin de testssl.sh"""
        import shutil
        testssl = shutil.which('testssl.sh')
        if not testssl:
            # Chercher dans le répertoire courant
            local_testssl = os.path.join(os.path.dirname(__file__), '..', 'bin', 'testssl.sh')
            if os.path.exists(local_testssl):
                return local_testssl
            raise ScannerError("testssl.sh not found")
        return testssl
    
    async def scan(self, host: str, port: int = 443) -> Dict:
        """
        Analyse SSL/TLS d'un hôte
        """
        self.logger.info(f"🔍 Scanning SSL/TLS for {host}:{port}")
        
        target = f"{host}:{port}" if port != 443 else host
        
        # Utiliser testssl.sh
        cmd = [
            self.testssl_path,
            '--quiet',
            '--json',
            target
        ]
        
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            
            if process.returncode != 0 and process.returncode != 1:  # testssl.sh peut retourner 1 pour vulnérabilités
                error_msg = stderr.decode() if stderr else "Unknown error"
                raise ScannerError(f"testssl.sh failed: {error_msg}")
            
            # Parser la sortie JSON
            results = self._parse_testssl_output(stdout.decode())
            
            self.logger.info(f"✅ SSL/TLS scan complete")
            return results
            
        except Exception as e:
            self.logger.error(f"SSL scan failed: {e}")
            raise ScannerError(f"SSL scan failed: {e}")
    
    def _parse_testssl_output(self, output: str) -> Dict:
        """
        Parse la sortie de testssl.sh
        """
        results = {
            'certificate': {},
            'protocols': [],
            'ciphers': [],
            'vulnerabilities': []
        }
        
        lines = output.split('\n')
        for line in lines:
            if line.startswith('{'):
                try:
                    data = json.loads(line)
                    findings = data.get('findings', [])
                    for finding in findings:
                        if 'protocol' in finding.get('id', '').lower():
                            results['protocols'].append({
                                'name': finding.get('protocol', ''),
                                'enabled': finding.get('severity', '') != 'NOT',
                                'weak': finding.get('severity', '') in ['WARN', 'LOW']
                            })
                        elif 'cipher' in finding.get('id', '').lower():
                            results['ciphers'].append({
                                'name': finding.get('cipher', ''),
                                'strength': finding.get('severity', '')
                            })
                        elif 'vuln' in finding.get('id', '').lower():
                            results['vulnerabilities'].append({
                                'name': finding.get('id', ''),
                                'severity': finding.get('severity', ''),
                                'cve': finding.get('cve', '')
                            })
                except:
                    pass
        
        return results
    
    async def check_heartbleed(self, host: str, port: int = 443) -> bool:
        """
        Vérifie la vulnérabilité Heartbleed
        """
        cmd = [self.testssl_path, '--quiet', '-H', f"{host}:{port}"]
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        stdout, _ = await process.communicate()
        return 'VULNERABLE' in stdout.decode()
    
    async def check_poodle(self, host: str, port: int = 443) -> bool:
        """
        Vérifie la vulnérabilité POODLE
        """
        cmd = [self.testssl_path, '--quiet', '-P', f"{host}:{port}"]
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        stdout, _ = await process.communicate()
        return 'VULNERABLE' in stdout.decode()
    
    def get_manual_verification(self, host: str) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
            'title': f"Vérification manuelle SSL/TLS - {host}",
            'steps': [
                f"1. openssl s_client -connect {host}:443 -tls1_2",
                f"2. openssl s_client -connect {host}:443 -tls1_1",
                f"3. openssl s_client -connect {host}:443 -tls1",
                f"4. openssl s_client -connect {host}:443 -ssl3",
                "5. Vérifier le certificat: openssl s_client -connect host:443 | openssl x509 -text"
            ]
        }