# core/engine.py
"""
WOMA ScanEngine - Moteur de chargement et d'execution des modules
"""

import asyncio
import importlib
import inspect
import pkgutil
import sys
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime
from urllib.parse import urlparse

from utils.logger import LoggerMixin
from core.exceptions import ModuleExecutionError


class ScanEngine(LoggerMixin):
    """Moteur d'execution des scans WOMA"""

    def __init__(self, config: Dict):
        self.config = config
        self.modules_dir = Path(__file__).parent.parent / "modules"
        self.modules: Dict = {}

        modules_path = str(self.modules_dir.parent)
        if modules_path not in sys.path:
            sys.path.insert(0, modules_path)

        self._load_modules()
        self.logger.info(f"[ENGINE] {len(self.modules)} modules charges")

    def _load_modules(self):
        """Charge dynamiquement tous les modules WOMA"""
        # Mapping: nom de dossier reel -> prefixe d'ID dans les commandes
        folder_to_id = {
            'info': 'info',
            'conf': 'conf',
            'idnt': 'idnt',
            'athn': 'athn',
            'athz': 'athz',
            'sess': 'sess',
            'ipnv': 'inpv',  # dossier ipnv = commandes inpv-*
            'errh': 'errh',
            'cryp': 'cryp',
            'busl': 'busl',
            'clnt': 'clnt',
            'apit': 'apit',
        }

        for folder, id_prefix in folder_to_id.items():
            for module_stem in self._list_module_names(folder):
                # module_stem ex: inpv_05_mysql

                # Construire l'ID de commande a partir du nom de fichier
                # inpv_05_mysql -> 05-mysql | inpv_01 -> 01
                parts = module_stem.split('_')
                if len(parts) >= 2:
                    num_parts = parts[1:]  # tout apres le prefixe
                    module_num = '-'.join(num_parts)
                else:
                    module_num = module_stem[-2:]

                module_id = f"{id_prefix}-{module_num}"

                try:
                    module_path = f"modules.{folder}.{module_stem}"
                    mod = importlib.import_module(module_path)

                    module_class = None
                    for name, obj in inspect.getmembers(mod):
                        if inspect.isclass(obj) and name.startswith('WSTG_'):
                            module_class = obj
                            break

                    if module_class:
                        self.modules[module_id] = module_class
                        self.logger.debug(f"  [OK] {module_id} -> {module_class.__name__}")
                    else:
                        self.logger.warning(f"  [SKIP] {module_id}: aucune classe WSTG_* trouvee")

                except Exception as e:
                    self.logger.warning(f"  [FAIL] {module_id}: {e}")

        self.logger.info(f"[ENGINE] Modules disponibles: {sorted(self.modules.keys())}")

    def _list_module_names(self, folder: str) -> List[str]:
        """Noms des modules d'un dossier OWASP (ex. ['info_01', 'info_02', …]).

        On interroge le package Python (pkgutil) au lieu de lister les fichiers
        *.py : cela fonctionne en mode source comme dans un exécutable Nuitka,
        où les modules sont compilés et n'existent plus sous forme de .py."""
        try:
            package = importlib.import_module(f"modules.{folder}")
        except Exception as e:
            self.logger.warning(f"  [FAIL] dossier {folder}: {e}")
            return []
        return sorted(
            info.name for info in pkgutil.iter_modules(package.__path__)
            if not info.ispkg and not info.name.startswith('__')
        )

    async def run_all(self, target: str, mode: str = "scan") -> Dict:
        """Execute tous les modules disponibles"""
        self.logger.info(f"[SCAN] Scan complet de {target} (mode={mode})")

        results = {
            'target': target,
            'mode': mode,
            'timestamp': datetime.now().isoformat(),
            'vulnerabilities': [],
            'modules_executed': [],
            'modules_failed': [],
            'summary': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        }

        for module_id, module_class in self.modules.items():
            try:
                module_instance = module_class(target, self.config)
                vulns = await module_instance.run(mode)

                for vuln in vulns:
                    vuln_dict = vuln.to_dict() if hasattr(vuln, 'to_dict') else vuln.__dict__
                    results['vulnerabilities'].append(vuln_dict)
                    sev = vuln_dict.get('severity', 'info')
                    if isinstance(sev, str) and sev in results['summary']:
                        results['summary'][sev] += 1

                results['modules_executed'].append({
                    'id': module_id,
                    'name': getattr(module_instance, 'name', module_id),
                    'vulns_found': len(vulns),
                    'status': 'success'
                })

            except Exception as e:
                self.logger.error(f"[ERROR] {module_id}: {e}")
                results['modules_failed'].append({'id': module_id, 'error': str(e)})

        return results

    _MODULE_ALIASES = {
        'config': 'conf', 'configuration': 'conf',
        'auth': 'athn', 'authn': 'athn', 'authentication': 'athn',
        'authz': 'athz', 'authorization': 'athz',
        'session': 'sess', 'sessions': 'sess',
        'input': 'inpv', 'injection': 'inpv',
        'error': 'errh', 'errors': 'errh',
        'crypto': 'cryp', 'cryptography': 'cryp', 'tls': 'cryp',
        'business': 'busl', 'logic': 'busl',
        'client': 'clnt', 'clientside': 'clnt',
        'api': 'apit', 'rest': 'apit',
        'identity': 'idnt',
        'information': 'info', 'recon': 'info',
    }

    async def run_module(self, module_id: str, target: str, mode: str = "scan") -> Dict:
        """Execute un module specifique"""
        # Résolution des aliases (config-01 → conf-01, auth-01 → athn-01, etc.)
        parts = module_id.split('-', 1)
        if len(parts) == 2 and parts[0] in self._MODULE_ALIASES:
            resolved = self._MODULE_ALIASES[parts[0]] + '-' + parts[1]
            if resolved in self.modules:
                self.logger.info(f"[ALIAS] {module_id} → {resolved}")
                module_id = resolved

        if module_id not in self.modules:
            self.logger.warning(f"[FALLBACK] Module {module_id} non trouve")
            return await self._fallback(module_id, target, mode)

        try:
            module_class = self.modules[module_id]
            module_instance = module_class(target, self.config)
            vulns = await module_instance.run(mode) or []

            vulns_dict = []
            for vuln in vulns:
                if hasattr(vuln, 'to_dict'):
                    vulns_dict.append(vuln.to_dict())
                elif hasattr(vuln, '__dict__'):
                    vulns_dict.append(vuln.__dict__)
                else:
                    vulns_dict.append(vuln)

            manual_verifications = self._generate_manual_verifications(module_id, vulns_dict, target)

            return {
                'module_id': module_id,
                'module_name': getattr(module_instance, 'name', module_id),
                'wstg_id': getattr(module_instance, 'wstg_id', ''),
                'target': target,
                'mode': mode,
                'timestamp': datetime.now().isoformat(),
                'vulnerabilities': vulns_dict,
                'count': len(vulns_dict),
                'manual_verifications': manual_verifications,
                'fallback': False
            }

        except Exception as e:
            self.logger.error(f"[ERROR] Execution {module_id}: {e}")
            import traceback
            traceback.print_exc()
            return await self._fallback(module_id, target, mode)

    async def _fallback(self, module_id: str, target: str, mode: str) -> Dict:
        """Fallback si un module ne peut pas etre charge"""
        parts = module_id.split('-')
        category = parts[0] if parts else 'unknown'
        num = parts[1] if len(parts) > 1 else '01'
        parsed = urlparse(target)
        domain = parsed.netloc or target
        if ':' in domain:
            domain = domain.split(':')[0]

        severity_map = {
            'info': 'info', 'conf': 'medium', 'idnt': 'medium',
            'athn': 'high', 'athz': 'high', 'sess': 'high',
            'inpv': 'high', 'errh': 'medium', 'cryp': 'high',
            'busl': 'medium', 'clnt': 'medium', 'apit': 'medium'
        }

        vuln = {
            'id': f"{module_id.upper()}-001",
            'name': f"[{module_id.upper()}] Test de securite",
            'description': f"Module {module_id} - Analyse de {domain}",
            'severity': severity_map.get(category, 'info'),
            'cvss': 4.0,
            'url': target,
            'evidence': f"Module {module_id} en mode fallback",
            'solution': "Verifier manuellement ce test",
            'type': 'security_test'
        }

        manual = self._generate_manual_verifications(module_id, [vuln], target)

        return {
            'module_id': module_id,
            'module_name': f"{category.upper()} Test {num}",
            'target': target,
            'mode': mode,
            'timestamp': datetime.now().isoformat(),
            'vulnerabilities': [vuln],
            'count': 1,
            'manual_verifications': manual,
            'fallback': True
        }

    def _generate_manual_verifications(self, module_id: str, vulnerabilities: List, target: str = "") -> List[Dict]:
        """Genere les commandes de verification manuelle pour chaque vulnerabilite"""
        verifications = []
        category = module_id.split('-')[0] if '-' in module_id else module_id

        MANUAL_TEMPLATES = {
            'inpv': {
                'xss': [
                    "# Test XSS reflechi",
                    f"curl '{target}?q=<script>alert(1)</script>'",
                    "# Dans le navigateur, entrer dans chaque champ: <script>alert('XSS')</script>",
                    "# Verifier si une alerte JavaScript apparait",
                ],
                'sqli': [
                    "# Test SQL Injection basique",
                    f"curl '{target}?id=1%27%20OR%20%271%27%3D%271%27--'",
                    "# sqlmap pour confirmation: sqlmap -u '{target}?id=1' --dbs",
                    "# Test manuel: ajouter ' a la fin des parametres et observer les erreurs",
                ],
                'lfi': [
                    "# Test LFI (Local File Inclusion)",
                    f"curl '{target}?file=../../../../etc/passwd'",
                    "# Verifier si le contenu de /etc/passwd apparait dans la reponse",
                    f"curl '{target}?page=php://filter/convert.base64-encode/resource=/etc/passwd'",
                ],
                'cmd': [
                    "# Test Command Injection",
                    f"curl '{target}?host=127.0.0.1;id'",
                    f"curl '{target}?cmd=id'",
                    "# Verifier si la sortie de commandes systeme apparait",
                ],
                'ssti': [
                    "# Test Server-Side Template Injection",
                    f"curl '{target}?name={{{{7*7}}}}'",
                    "# Si la reponse contient '49', SSTI Jinja2 confirme",
                    "# Payload exploitation: {{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
                ],
            },
            'athn': [
                "# Test authentification par defaut",
                f"curl -u admin:admin {target}",
                f"curl -u admin:password {target}",
                "# Hydra brute-force: hydra -l admin -P /usr/share/wordlists/rockyou.txt -s 80 target http-get /admin",
            ],
            'conf': [
                "# Verification des headers de securite",
                f"curl -I {target}",
                "# Verifier: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options",
                f"# nikto -h {target}",
            ],
            'cryp': [
                "# Analyse SSL/TLS",
                f"openssl s_client -connect {target.replace('https://', '').replace('http://', '')}:443",
                "# testssl.sh pour rapport complet: testssl.sh {target}",
                "# sslscan pour details: sslscan {target}",
            ],
            'sess': [
                "# Analyse des cookies de session",
                f"curl -c cookies.txt -b cookies.txt -v {target}",
                "# Verifier: HttpOnly, Secure, SameSite, expiration",
                "# Test CSRF: voir si les formulaires ont des tokens anti-CSRF",
            ],
        }

        for vuln in vulnerabilities:
            vuln_type = str(vuln.get('type', '')).lower()
            vuln_name = vuln.get('name', module_id)
            vuln_url = vuln.get('url', target)

            # Choisir le template adapte
            if category == 'inpv':
                key = 'xss'
                if 'sql' in vuln_type or 'sqli' in vuln_type or 'inpv-05' in module_id:
                    key = 'sqli'
                elif 'lfi' in vuln_type or 'lfi' in module_id:
                    key = 'lfi'
                elif 'cmd' in vuln_type or 'command' in vuln_type or 'inpv-12' in module_id:
                    key = 'cmd'
                elif 'ssti' in vuln_type or 'inpv-18' in module_id:
                    key = 'ssti'
                commands = MANUAL_TEMPLATES['inpv'].get(key, MANUAL_TEMPLATES['inpv']['xss'])
            else:
                commands = MANUAL_TEMPLATES.get(category, [
                    f"# Verification manuelle pour {module_id}",
                    f"curl -v {vuln_url}",
                    f"curl -I {vuln_url}",
                    "# Analyser la reponse pour confirmer la vulnerabilite",
                ])

            verifications.append({
                'vulnerability': vuln_name,
                'module': module_id,
                'commands': commands,
                'url': vuln_url,
                'steps': [
                    f"1. Lancer: {commands[1] if len(commands) > 1 else 'curl -v ' + vuln_url}",
                    "2. Analyser la reponse du serveur",
                    "3. Comparer avec une requete normale sans payload",
                    "4. Si le comportement differe, la vulnerabilite est confirmee",
                    "5. Documenter les preuves pour le rapport",
                ],
                'expected_result': "Comportement anormal indiquant une vulnerabilite",
                'false_positive_check': "Tester plusieurs fois avec des payloads differents pour confirmer"
            })

        return verifications

    def get_module_info(self, module_id: str) -> Optional[Dict]:
        """Retourne les informations sur un module"""
        if module_id in self.modules:
            cls = self.modules[module_id]
            return {
                'id': module_id,
                'class': cls.__name__,
                'name': getattr(cls, 'name', module_id),
                'wstg_id': getattr(cls, 'wstg_id', 'Unknown')
            }
        return None

    def list_modules(self) -> List[Dict]:
        """Liste tous les modules disponibles"""
        return sorted([
            {'id': mid, 'name': getattr(cls, 'name', mid)}
            for mid, cls in self.modules.items()
        ], key=lambda x: x['id'])
