# modules/inpv/inpv_05.py
"""
WSTG-INPV-05: Testing for SQL Injection (General Detection)
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import time
from collections import defaultdict
from typing import List, Dict, Optional
from enum import Enum

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class SQLiType(Enum):
    ERROR_BASED = "error_based"
    UNION_BASED = "union_based"
    BLIND_BOOLEAN = "blind_boolean"
    BLIND_TIME = "blind_time"
    STACKED = "stacked"

class WSTG_INPV_05(BaseModule):
    """
    Module de détection générale des injections SQL
    Identifie le type et la base de données, puis délègue au module spécifique
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "SQL Injection (Detection)"
        self.wstg_id = "WSTG-INPV-05"
        self.description = "General SQL injection detection and fingerprinting"

        # Payloads de détection
        self.payloads = {
        'generic': load_payloads('sqli_generic.txt'),
        'fingerprint': load_payloads('sqli_fingerprint.txt')
        }

        # Signatures de bases de données
        self.db_signatures = {
        'mysql': {
        'version': r'MySQL|mysql_fetch|mysqli',
        'error': r"Unknown column '.*?' in '.*?'",
        'comment': '-- -',
        'concat': 'CONCAT()',
        'info_schema': 'information_schema'
        },
        'oracle': {
        'version': r'Oracle|ORA-|oracle',
        'error': r'ORA-[0-9]{5}',
        'comment': '--',
        'concat': '||',
        'info_schema': 'all_tables'
        },
        'mssql': {
        'version': r'Microsoft SQL Server|MSSQL|SQL Server',
        'error': r'Microsoft OLE DB|Unclosed quotation mark',
        'comment': '--',
        'concat': '+',
        'info_schema': 'sysobjects'
        },
        'postgresql': {
        'version': r'PostgreSQL|Postgres',
        'error': r'ERROR: syntax error at or near',
        'comment': '--',
        'concat': '||',
        'info_schema': 'pg_catalog'
        },
        'sqlite': {
        'version': r'SQLite|sqlite',
        'error': r'SQL logic error',
        'comment': '--',
        'concat': '||',
        'info_schema': 'sqlite_master'
        }
        }

        self.detected_db = None
        self.injection_type = None
        self.vulnerable_points = []

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection générique SQLi
        """
        self.logger.info(f" Scan SQL Injection (générique) sur {self.target}")

        try:
            # 1. Trouver les points d'entrée
            entry_points = await self._find_entry_points()
            self.logger.info(f" {len(entry_points)} points d'entrée")

            # 2. Tester avec payloads génériques
            for point in entry_points:
                result = await self._test_generic(point)
                if result:
                    self.vulnerable_points.append(result)

            # 3. Fingerprinting base de données
            if self.vulnerable_points:
                self.detected_db = await self._fingerprint_db()
                self.logger.info(f" Base de données détectée: {self.detected_db}")

                # 4. Créer les vulnérabilités
                for vp in self.vulnerable_points:
                    vuln = self._create_vulnerability(vp)
                    self.vulnerabilities.append(vuln)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Redirige vers le module spécifique
        """
        self.logger.info(f" Exploitation SQL Injection sur {self.target}")

        if not self.detected_db or not self.vulnerable_points:
            self.logger.warning(" Aucune vulnérabilité détectée ou base inconnue")
            return []

            # Rediriger vers le module spécifique
            module_map = {
            'mysql': 'inpv_05_mysql',
            'oracle': 'inpv_05_ora',
            'mssql': 'inpv_05_mssql',
            'postgresql': 'inpv_05_pgsql'
            }

            if self.detected_db in module_map:
                self.logger.info(f" Redirection vers module {module_map[self.detected_db]}")
                # Note: Dans l'implémentation réelle, on importerait et exécuterait le module
                return []

                return []

    async def _find_entry_points(self) -> List[Dict]:
        """
        Trouve les points d'entrée potentiels
        """
        entry_points = []

        try:
            response, status, headers = await self.http.get(self.target)

            # Paramètres GET
            if '?' in self.target:
                base, query = self.target.split('?', 1)
                params = query.split('&')
                for param in params:
                    if '=' in param:
                        name, value = param.split('=', 1)
                        entry_points.append({
                        'url': base,
                        'method': 'GET',
                        'parameter': name,
                        'original_value': value,
                        'type': 'get'
                        })

            # Formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for field in form.get('fields', []):
                    if field.get('type') in ['text', 'search', 'textarea']:
                        entry_points.append({
                            'url': form['action'],
                            'method': form['method'],
                            'parameter': field['name'],
                            'type': 'post',
                            'form': form
                        })

        except Exception as e:
            self.logger.debug(f"Erreur recherche points d'entrée: {e}")

        return entry_points

    async def _test_generic(self, point: Dict) -> Optional[Dict]:
        """
        Teste un point avec des payloads génériques
        """
        url = point['url']
        param = point['parameter']
        method = point.get('method', 'GET')

        # Payloads de détection rapide
        test_payloads = [
        ("'", "error"),
        ("\"", "error"),
        ("' OR '1'='1", "boolean_true"),
        ("' OR '1'='2", "boolean_false"),
        ("' AND SLEEP(5)--", "time"),
        ("' UNION SELECT NULL--", "union")
        ]

        responses = {}

        import asyncio
        for payload, payload_type in test_payloads[:5]:
            try:
                if method.upper() == 'GET':
                    test_url = self._build_url(url, param, payload)
                    response, status, headers = await asyncio.wait_for(
                        self.http.get(test_url), timeout=6)
                else:
                    data = {param: payload}
                    response, status, headers = await asyncio.wait_for(
                        self.http.post(url, data=data), timeout=6)

                responses[payload_type] = {
                    'response': response,
                    'status': status,
                    'time': time.time()
                }

            except Exception as e:
                self.logger.debug(f"Erreur test {payload}: {e}")

        return self._analyze_responses(point, responses)

    def _analyze_responses(self, point: Dict, responses: Dict) -> Optional[Dict]:
        """
        Analyse les réponses pour détecter une injection
        """
        if 'error' not in responses:
            # Try boolean check even without error response
            if 'boolean_true' in responses and 'boolean_false' in responses:
                if responses['boolean_true']['response'] != responses['boolean_false']['response']:
                    return {
                        'point': point,
                        'db': 'unknown',
                        'type': SQLiType.BLIND_BOOLEAN,
                        'confidence': 0.7,
                        'evidence': 'Different responses for true/false conditions'
                    }
            return None

        error_response = responses['error']['response']

        # Vérifier les erreurs SQL
        for db, sig in self.db_signatures.items():
            if re.search(sig['error'], error_response, re.IGNORECASE):
                return {
                    'point': point,
                    'db': db,
                    'type': SQLiType.ERROR_BASED,
                    'confidence': 0.9,
                    'evidence': error_response[:200]
                }

        # Vérifier les tests booléens
        if 'boolean_true' in responses and 'boolean_false' in responses:
            if responses['boolean_true']['response'] != responses['boolean_false']['response']:
                return {
                    'point': point,
                    'db': 'unknown',
                    'type': SQLiType.BLIND_BOOLEAN,
                    'confidence': 0.7,
                    'evidence': 'Different responses for true/false conditions'
                }

        return None

    async def _fingerprint_db(self) -> str:
        """
        Identifie la base de données
        """
        db_scores = defaultdict(int)

        for payload in self.payloads['fingerprint'][:20]:
            for point in self.vulnerable_points[:3]: # Tester sur 3 points max
                url = point['point']['url']
                param = point['point']['parameter']

                test_url = self._build_url(url, param, payload)

                try:
                    response, status, headers = await self.http.get(test_url)

                    for db, sig in self.db_signatures.items():
                        if re.search(sig['version'], response, re.IGNORECASE):
                            db_scores[db] += 1
                            if sig['comment'] in payload and sig['comment'] in response:
                                db_scores[db] += 1

                except Exception as e:
                    continue

        if db_scores:
            return max(db_scores, key=db_scores.get)

        return 'unknown'

    def _build_url(self, base_url: str, param: str, payload: str) -> str:
        """
        Construit une URL avec payload
        """
        import urllib.parse
        encoded = urllib.parse.quote(payload)

        if '?' in base_url:
            return f"{base_url}&{param}={encoded}"
        else:
            return f"{base_url}?{param}={encoded}"

    def _extract_forms(self, html: str) -> List[Dict]:
        """
        Extrait les formulaires du HTML
        """
        import re
        forms = []

        form_pattern = r'<form.*?</form>'
        input_pattern = r'<input.*?>'

        for form_html in re.findall(form_pattern, html, re.DOTALL | re.IGNORECASE):
            method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.IGNORECASE)
            action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.IGNORECASE)

            fields = []
            for input_html in re.findall(input_pattern, form_html, re.IGNORECASE):
                name_match = re.search(r'name=["\'](.*?)["\']', input_html, re.IGNORECASE)
                type_match = re.search(r'type=["\'](.*?)["\']', input_html, re.IGNORECASE)

                if name_match:
                    fields.append({
                        'name': name_match.group(1),
                        'type': type_match.group(1) if type_match else 'text'
                    })

            forms.append({
                'action': action_match.group(1) if action_match else self.target,
                'method': method_match.group(1).upper() if method_match else 'GET',
                'fields': fields
            })

        return forms

    def _create_vulnerability(self, point_data: Dict) -> Vulnerability:
        """
        Crée un objet vulnérabilité
        """
        point = point_data['point']

        return Vulnerability(
        id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
        name="SQL Injection",
        description=f"Potential SQL injection in parameter '{point['parameter']}'",
        severity=Severity.HIGH,
        cvss=8.0,
        url=point['url'],
        parameter=point['parameter'],
        method=point.get('method', 'GET'),
        detected_db=point_data.get('db', 'unknown'),
        injection_type=point_data.get('type', SQLiType.ERROR_BASED).value,
        confidence=point_data.get('confidence', 0.5),
        evidence=point_data.get('evidence', ''),
        solution="Voir le module spécifique à la base de données",
        references=[
        "https://owasp.org/www-community/attacks/SQL_Injection",
        "https://portswigger.net/web-security/sql-injection"
        ]
        )

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle SQL Injection sur {vuln.parameter}",
        'steps': [
        f"1. Test basique: {vuln.url}?{vuln.parameter}=1'",
        f"2. Test booléen: {vuln.url}?{vuln.parameter}=1' AND '1'='1",
        f"3. Test booléen: {vuln.url}?{vuln.parameter}=1' AND '1'='2",
        "4. Comparez les réponses",
        "5. Test UNION: 1' UNION SELECT NULL--",
        "6. Test time: 1' AND SLEEP(5)--"
        ],
        'tools': [
        "sqlmap: sqlmap -u \"{vuln.url}?{vuln.parameter}=1\" --dbs",
        "Burp Suite Scanner",
        "Manual testing with curl"
        ],
        'risk': "Un attaquant peut extraire toute la base de données",
        'impact': "Vol de données, contournement d'authentification, RCE possible"
        }