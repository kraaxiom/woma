# modules/inpv/inpv_04.py
"""
WSTG-INPV-04: Testing for HTTP Parameter Pollution
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import urllib.parse
from typing import List, Dict, Optional
from collections import defaultdict

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_INPV_04(BaseModule):
    """
    Module de test pour HTTP Parameter Pollution (HPP)
    Détecte comment l'application gère les paramètres multiples
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "HTTP Parameter Pollution"
        self.wstg_id = "WSTG-INPV-04"
        self.description = "Test for HTTP Parameter Pollution vulnerabilities"

        # Technologies détectées
        self.tests = {
        'asp.net': {'name': 'ASP.NET', 'signature': 'aspx|asp.net|viewstate'},
        'php': {'name': 'PHP', 'signature': 'php|php5|php7'},
        'j2ee': {'name': 'J2EE', 'signature': 'jsp|jsessionid|servlet'},
        'nodejs': {'name': 'Node.js/Express', 'signature': 'express|nodejs'},
        'python': {'name': 'Python', 'signature': 'django|flask|python'}
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des vulnérabilités HPP
        """
        self.logger.info(f" Scan HTTP Parameter Pollution sur {self.target}")

        try:
            # 1. Identifier la technologie
            tech = await self._detect_technology()
            self.logger.info(f" Technologie détectée: {tech}")

            # 2. Trouver les points d'entrée
            entry_points = await self._find_entry_points()
            self.logger.info(f" {len(entry_points)} points d'entrée")

            # 3. Tester chaque point
            for point in entry_points:
                await self._test_hpp(point, tech)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Confirmation des vulnérabilités
        """
        self.logger.info(f" Exploitation HPP sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            # Tenter de contourner une validation
            success = await self._attempt_bypass(vuln)

            if success:
                vuln.confirmed = True
                vuln.severity = Severity.MEDIUM
                vuln.cvss = 5.3
                vuln.manual_check = self._get_manual_verification(vuln)
                confirmed.append(vuln)

                return confirmed

    async def _detect_technology(self) -> str:
        """
        Détecte la technologie serveur
        """
        try:
            response, status, headers = await self.http.get(self.target)

            # Vérifier les en-têtes
            server = headers.get('server', '').lower()
            powered_by = headers.get('x-powered-by', '').lower()

            for tech, data in self.tests.items():
                if data['signature'] in server or data['signature'] in powered_by:
                    return tech

            for tech, data in self.tests.items():
                if data['signature'] in response.lower():
                    return tech

        except Exception as e:
            self.logger.debug(f"Erreur détection technologie: {e}")

        return 'unknown'

    async def _find_entry_points(self) -> List[Dict]:
        """
        Trouve les points d'entrée à tester
        """
        entry_points = []

        try:
            response, status, headers = await self.http.get(self.target)

            # Extraire les formulaires
            forms = self._extract_forms(response)
            for form in forms:
                for field in form.get('fields', []):
                    if field.get('type') in ['text', 'hidden', 'select']:
                        entry_points.append({
                        'url': form['action'],
                        'method': form['method'],
                        'parameter': field['name'],
                        'type': 'form'
                        })

            # Extraire les paramètres d'URL
            if '?' in self.target:
                base, query = self.target.split('?', 1)
                url_params = query.split('&')
                for p in url_params:
                    if '=' in p:
                        pname, pvalue = p.split('=', 1)
                        entry_points.append({
                        'url': base,
                        'method': 'GET',
                        'parameter': pname,
                        'original_value': pvalue,
                        'type': 'url'
                        })

        except Exception as e:
            self.logger.debug(f"Erreur recherche points d'entrée: {e}")

        return entry_points

    async def _test_hpp(self, point: Dict, tech: str):
        """
        Teste HPP sur un point d'entrée
        """
        url = point['url']
        param = point['parameter']
        method = point.get('method', 'GET')

        # Construire des requêtes avec paramètres multiples
        test_cases = self._generate_test_cases(param, tech)

        responses = {}

        for test_name, params in test_cases.items():
            try:
                if method.upper() == 'GET':
                    response, status, headers = await self.http.get(
                    self._build_url(url, params)
                    )
                else:
                    response, status, headers = await self.http.post(
                        url, data=params)

                responses[test_name] = {
                    'response': response,
                    'status': status,
                    'length': len(response)
                }

            except Exception as e:
                self.logger.debug(f"Erreur test {test_name}: {e}")

        vuln = self._analyze_responses(point, responses, tech)
        if vuln:
            self.vulnerabilities.append(vuln)

    def _generate_test_cases(self, param: str, tech: str) -> Dict:
        """
        Génère des cas de test selon la technologie
        """
        test_cases = {
        'single': {param: 'value1'},
        'duplicate': {param: ['value1', 'value2']},
        'array': {f"{param}[]": ['value1', 'value2']},
        'param[]': {f"{param}[]": 'value1', f"{param}[]": 'value2'},
        'param[0]': {f"{param}[0]": 'value1', f"{param}[1]": 'value2'}
        }

        # Cas spécifiques par technologie
        if tech == 'php':
            test_cases['php_array'] = {f"{param}[]": 'value1', f"{param}[]": 'value2'}
        elif tech == 'asp.net':
            test_cases['asp_multiple'] = {param: 'value1', param: 'value2'}
        elif tech == 'j2ee':
            test_cases['j2ee_multiple'] = {param: 'value1', param: 'value2'}

        return test_cases

    def _analyze_responses(self, point: Dict, responses: Dict, tech: str) -> Optional[Vulnerability]:
        """
        Analyse les réponses pour détecter des incohérences
        """
        if 'single' not in responses:
            return None

        base_response = responses['single']['response']

        for test_name, result in responses.items():
            if test_name == 'single':
                continue

            if result['response'] != base_response:
                return Vulnerability(
                id=f"{self.wstg_id}-{len(self.vulnerabilities)+1}",
                name="HTTP Parameter Pollution",
                description=f"Parameter '{point['parameter']}' behaves differently with multiple values",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=point['url'],
                parameter=point['parameter'],
                method=point.get('method', 'GET'),
                technology=tech,
                test_case=test_name,
                evidence=f"Base length: {len(base_response)}, Test length: {result['length']}",
                solution=self._get_solution(),
                references=[
                "https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution",
                "https://portswigger.net/kb/issues/00400100_http-parameter-pollution"
                ]
                )

        return None

    def _build_url(self, base_url: str, params: Dict) -> str:
        """
        Construit une URL avec paramètres multiples
        """
        query_parts = []
        for key, value in params.items():
            if isinstance(value, list):
                for v in value:
                    query_parts.append(f"{urllib.parse.quote(key)}={urllib.parse.quote(str(v))}")
            else:
                query_parts.append(f"{urllib.parse.quote(key)}={urllib.parse.quote(str(value))}")

        query_string = '&'.join(query_parts)

        if '?' in base_url:
            return f"{base_url}&{query_string}"
        else:
            return f"{base_url}?{query_string}"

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

    async def _attempt_bypass(self, vuln: Vulnerability) -> bool:
        """
        Tente de contourner une validation avec HPP
        """
        # Exemple: contournement de validation d'ID
        url = vuln.url
        param = vuln.parameter

        test_payloads = [
        {param: ['1', '2']}, # Deux valeurs
        {f"{param}[]": '1', f"{param}[]": '2'}, # Style PHP
        {param: '1', param: '2'}, # Paramètres multiples
        {f"{param}[0]": '1', f"{param}[1]": '2'} # Style tableau
        ]

        for payload in test_payloads:
            try:
                test_url = self._build_url(url, payload)
                response, status, headers = await self.http.get(test_url)

                # Vérifier si on a accédé à une ressource différente
                if 'admin' in response.lower() or 'confidential' in response.lower():
                    return True

            except Exception as e:
                continue

            return False

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle HPP sur {vuln.parameter}",
        'steps': [
        f"1. Accédez à: {vuln.url}?{vuln.parameter}=1",
        f"2. Puis à: {vuln.url}?{vuln.parameter}=1&{vuln.parameter}=2",
        f"3. Observez la différence de comportement",
        "4. Essayez aussi: ?param[]=1&param[]=2",
        "5. Si les réponses diffèrent, l'application est vulnérable"
        ],
        'burp_suite': """
        1. Capturez une requête avec Burp Suite
        2. Envoyez-la à Repeater
        3. Ajoutez le même paramètre plusieurs fois
        4. Observez comment l'application traite chaque valeur
        """,
        'risk': "Contournement de validation, injection, désynchronisation",
        'impact': "Bypass de sécurité, injection SQL secondaire, désynchronisation d'état"
        }

    def _get_solution(self) -> str:
        """
        Retourne la solution pour corriger la vulnérabilité
        """
        return """
        Pour corriger HTTP Parameter Pollution:

        1. Définir une politique claire pour les paramètres multiples:
        - Décider quelle valeur est utilisée (première, dernière, toutes)
        - Documenter et appliquer uniformément

        2. Validation côté serveur:
        - Accepter uniquement le format attendu (pas de paramètres multiples)
        - Rejeter les requêtes avec paramètres dupliqués
        - Normaliser les entrées avant traitement

        3. Framework sécurisés:
        - La plupart des frameworks modernes gèrent cela automatiquement
        - Vérifier la documentation du framework

        4. Tests:
        - Tester tous les paramètres avec des valeurs multiples
        - Vérifier les comportements inattendus
        - Scanner automatique HPP
        """