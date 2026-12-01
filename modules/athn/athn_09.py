# modules/athn/athn_09.py
"""
WSTG-ATHN-09: Testing for Weak Password Change or Reset Functionalities
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import time
import asyncio
from typing import List, Dict, Optional
import urllib.parse
import hashlib

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_ATHN_09(BaseModule):
    """
    Module de test de la réinitialisation de mot de passe
    Détecte les failles dans le processus de reset
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Weak Password Change or Reset Functionalities"
        self.wstg_id = "WSTG-ATHN-09"
        self.description = "Test password reset functionality for vulnerabilities"

        # Pages de réinitialisation
        self.reset_pages = [
        '/forgot-password',
        '/reset-password',
        '/password-reset',
        '/recover-password',
        '/lost-password',
        '/forgot',
        '/reset',
        '/account/reset'
        ]

        # Faiblesses de token
        self.token_weaknesses = [
        'email in token',
        'username in token',
        'timestamp in token',
        'sequential token',
        'short token',
        'predictable token'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Test de la réinitialisation de mot de passe
        """
        self.logger.info(f" Scan Password Reset sur {self.target}")

        try:
            # 1. Trouver la page de reset
            reset_page = await self._find_reset_page()
            if not reset_page:
                self.logger.info(" Aucune page de reset trouvée")
                return self.vulnerabilities

            self.logger.info(f" Page de reset: {reset_page}")

            # 2. Analyser le processus de reset
            await self._analyze_reset_process(reset_page)

            # 3. Tester la récupération de token
            tokens = await self._collect_reset_tokens(reset_page)

            # 4. Analyser la force des tokens
            if tokens:
                await self._analyze_token_strength(tokens, reset_page)

            # 5. Tester le vol de token
            await self._test_token_theft(reset_page)

            # 6. Tester le délai d'expiration
            await self._test_token_expiration(reset_page)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Prise de contrôle de compte via reset
        """
        self.logger.info(f" Exploitation Password Reset sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'weak_reset_token':
                # Tenter de générer un token valide
                token = await self._generate_valid_token(vuln)

                if token:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.generated_token = token
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_reset_page(self) -> Optional[str]:
        """
        Trouve la page de réinitialisation
        """
        for page in self.reset_pages:
            test_url = urllib.parse.urljoin(self.target, page)

            try:
                response, status, headers = await asyncio.wait_for(self.http.get(test_url), timeout=5)

                if status == 200:
                    # Vérifier les indicateurs
                    indicators = ['email', 'username', 'reset', 'forgot']
                    response_lower = response.lower()

                    if any(ind in response_lower for ind in indicators):
                        return test_url

            except Exception as e:
                continue

        return None

    async def _analyze_reset_process(self, reset_page: str):
        """
        Analyse le processus de réinitialisation
        """
        # Tester avec différents utilisateurs
        test_users = ['admin', 'test@test.com', 'unknown_user']

        for user in test_users:
            try:
                data = {'email': user, 'username': user}
                response, status, headers = await asyncio.wait_for(self.http.post(reset_page, data=data), timeout=5)

                # Vérifier si le message révèle l'existence du compte
                self._analyze_reset_response(response, user, reset_page)

            except Exception as e:
                continue

    def _analyze_reset_response(self, response: str, user: str, reset_page: str):
        """
        Analyse la réponse de réinitialisation
        """
        response_lower = response.lower()

        # Messages différents selon l'existence du compte
        account_exists = ['email sent', 'check your email', 'instructions sent']
        account_not_exists = ['not found', "doesn't exist", 'invalid email']

        for indicator in account_exists:
            if indicator in response_lower:
                # Le compte existe - potentiel d'énumération
                vuln = Vulnerability(
                id=f"{self.wstg_id}-ENUM-{len(self.vulnerabilities)+1}",
                name="Account Enumeration via Password Reset",
                description=f"Reset page reveals if account '{user}' exists",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=reset_page,
                category='enumeration',
                evidence=f"Message '{indicator}' for user '{user}'",
                solution="Use generic messages for all reset attempts",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                break

        for indicator in account_not_exists:
            if indicator in response_lower:
                # Le compte n'existe pas - confirmation
                vuln = Vulnerability(
                id=f"{self.wstg_id}-NONEXIST-{len(self.vulnerabilities)+1}",
                name="Account Non-Existence Revealed",
                description=f"Reset page confirms account '{user}' doesn't exist",
                severity=Severity.MEDIUM,
                cvss=5.0,
                url=reset_page,
                category='enumeration',
                evidence=f"Message '{indicator}' for user '{user}'",
                solution="Use generic messages for all reset attempts",
                references=[]
                )
                self.vulnerabilities.append(vuln)
                break

    async def _collect_reset_tokens(self, reset_page: str) -> List[str]:
        """
        Collecte des tokens de réinitialisation
        """
        tokens = []

        # Simuler plusieurs demandes de reset
        for i in range(5):
            username = f"testuser{i}"

            try:
                # Demander un reset
                data = {'email': f"{username}@test.com"}
                response, status, headers = await asyncio.wait_for(self.http.post(reset_page, data=data), timeout=5)

                # Extraire le token de la réponse ou du mail (simulé)
                # Dans un test réel, on analyserait le mail ou les redirections
                token_match = re.search(r'token=([a-f0-9]+)', response)
                if token_match:
                    tokens.append(token_match.group(1))

            except Exception as e:
                continue

        return tokens

    async def _analyze_token_strength(self, tokens: List[str], reset_page: str):
        """
        Analyse la force des tokens de reset
        """
        if not tokens:
            return

        issues = []

        # Tous les tokens identiques
        if len(set(tokens)) == 1:
            issues.append("Tokens are identical")

        # Token trop court
        for token in tokens:
            if len(token) < 16:
                issues.append("Token too short (< 16 chars)")
                break

        # Token seulement hexadécimal
        for token in tokens:
            if not re.match(r'^[a-f0-9]+$', token):
                issues.append("Token may contain predictable patterns")
                break

        # Token séquentiel
        try:
            int_tokens = [int(t, 16) for t in tokens if re.match(r'^[a-f0-9]+$', t)]
            if len(int_tokens) > 1:
                differences = [int_tokens[i+1] - int_tokens[i] for i in range(len(int_tokens)-1)]
                if all(1 <= d <= 10 for d in differences):
                    issues.append("Tokens appear sequential")
        except:
            pass

        if issues:
            vuln = Vulnerability(
            id=f"{self.wstg_id}-TOKEN-{len(self.vulnerabilities)+1}",
            name="Weak Password Reset Tokens",
            description=f"Reset tokens have weaknesses: {', '.join(issues)}",
            severity=Severity.CRITICAL,
            cvss=9.0,
            url=reset_page,
            category='weak_reset_token',
            evidence=f"Issues: {', '.join(issues)}",
            solution="Use cryptographically secure random tokens with sufficient entropy",
            references=[]
            )
            self.vulnerabilities.append(vuln)

    async def _test_token_theft(self, reset_page: str):
        """
        Teste la vulnérabilité au vol de token
        """
        try:
            # Simuler une demande de reset
            data = {'email': 'test@test.com'}
            response, status, headers = await asyncio.wait_for(self.http.post(reset_page, data=data), timeout=5)

            # Chercher le token dans la réponse (URL, paramètre)
            token_match = re.search(r'token=([^&"\']+)', response)
            if token_match:
                token = token_match.group(1)

                # Tester si le token est utilisable depuis une IP différente
                reset_url = f"{self.target}/reset?token={token}"
                headers_with_ip = {'X-Forwarded-For': '10.0.0.100'}

                response, status, headers = await asyncio.wait_for(self.http.get(reset_url, headers=headers_with_ip), timeout=5)

                if await self.looks_found(reset_url, status, response):
                    vuln = Vulnerability(
                    id=f"{self.wstg_id}-THEFT-{len(self.vulnerabilities)+1}",
                    name="Password Reset Token Theft Vulnerability",
                    description="Reset token can be used from different IP",
                    severity=Severity.HIGH,
                    cvss=7.5,
                    url=reset_page,
                    category='token_theft',
                    evidence="Token works from different IP",
                    solution="Bind tokens to IP or session",
                    references=[]
                    )
                    self.vulnerabilities.append(vuln)

        except Exception as e:
            pass

    async def _test_token_expiration(self, reset_page: str):
        """
        Teste le délai d'expiration des tokens
        """
        try:
            # Demander un token
            data = {'email': 'test@test.com'}
            response, status, headers = await asyncio.wait_for(self.http.post(reset_page, data=data), timeout=5)

            token_match = re.search(r'token=([^&"\']+)', response)
            if not token_match:
                return

            token = token_match.group(1)
            reset_url = f"{self.target}/reset?token={token}"

            # Attendre (simulé)
            await asyncio.sleep(2)

            # Tester le token après différents délais
            test_delays = [30, 60, 300, 3600]

            for delay in test_delays:
                # Dans un vrai test, on attendrait réellement
                # Ici on simule en testant directement
                response, status, headers = await asyncio.wait_for(self.http.get(reset_url), timeout=5)

                if status == 200:
                    if delay > 3600: # Plus d'une heure
                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-EXPIRY-{len(self.vulnerabilities)+1}",
                        name="Excessive Token Lifetime",
                        description=f"Reset token valid for more than {delay} seconds",
                        severity=Severity.HIGH,
                        cvss=7.0,
                        url=reset_page,
                        category='long_token_lifetime',
                        evidence=f"Token still valid after {delay}s",
                        solution="Limit reset token lifetime to 15-30 minutes",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)
                        break

        except Exception as e:
            pass

    async def _generate_valid_token(self, vuln: Vulnerability) -> Optional[str]:
        """
        Tente de générer un token valide
        """
        # Implémentation spécifique selon la faiblesse
        return None

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Demandez un reset de mot de passe",
        "2. Vérifiez l'email reçu (URL, token)",
        "3. Analysez le token: longueur, caractères, pattern",
        "4. Testez plusieurs resets, comparez les tokens",
        "5. Essayez d'utiliser un token depuis une IP différente",
        "6. Attendez 1h et testez si le token fonctionne toujours"
        ],
        'tools': f"""
# Demander un reset
curl -X POST -d "email=test@test.com" {self.target}/forgot-password

# Utiliser un token
curl {self.target}/reset?token=TOKEN_VALUE

# Tester depuis IP différente
curl -H "X-Forwarded-For: 1.2.3.4" {self.target}/reset?token=TOKEN

# Analyser la force du token
echo "TOKEN_VALUE" | wc -c
echo "TOKEN_VALUE" | base64 -d 2>/dev/null
        """
        }
