# modules/sess/sess_02.py
"""
WSTG-SESS-02: Testing for Cookies Attributes
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
from typing import List, Dict, Optional
import urllib.parse

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_SESS_02(BaseModule):
    """
    Module de test des attributs des cookies
    Vérifie Secure, HttpOnly, SameSite, Domain, Path, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Testing for Cookies Attributes"
        self.wstg_id = "WSTG-SESS-02"
        self.description = "Test cookie attributes for security best practices"

        # Attributs de sécurité
        self.security_attributes = {
        'secure': {
        'description': 'Cookie sent only over HTTPS',
        'required': True,
        'score': 3
        },
        'httponly': {
        'description': 'Cookie inaccessible to JavaScript',
        'required': True,
        'score': 3
        },
        'samesite': {
        'description': 'CSRF protection',
        'required': True,
        'score': 2,
        'values': ['lax', 'strict']
        },
        'domain': {
        'description': 'Domain restriction',
        'required': False,
        'score': 1
        },
        'path': {
        'description': 'Path restriction',
        'required': False,
        'score': 1
        },
        'max-age': {
        'description': 'Expiration time',
        'required': True,
        'score': 1
        },
        'expires': {
        'description': 'Expiration date',
        'required': False,
        'score': 1
        }
        }

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Analyse des attributs des cookies
        """
        self.logger.info(f" Scan Cookies Attributes sur {self.target}")

        try:
            # 1. Collecter tous les cookies
            cookies = await self._collect_cookies()
            self.logger.info(f" {len(cookies)} cookies trouvés")

            # 2. Analyser chaque cookie
            for cookie in cookies:
                await self._analyze_cookie_attributes(cookie)

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Test d'exploitation des cookies faibles
        """
        self.logger.info(f" Exploitation Cookies Attributes sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'missing_secure' and not self.target.startswith('https'):
                # Vérifier si le cookie peut être intercepté
                intercepted = await self._simulate_cookie_interception(vuln)

                if intercepted:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _collect_cookies(self) -> List[Dict]:
        """
        Collecte tous les cookies du site
        """
        cookies = []

        try:
            response, status, headers = await self.http.get(self.target)

            if 'set-cookie' in headers:
                # Peut y avoir plusieurs en-têtes Set-Cookie
                set_cookies = headers.get_all('set-cookie') if hasattr(headers, 'get_all') else [headers['set-cookie']]

                for set_cookie in set_cookies:
                    cookie_info = self._parse_cookie(set_cookie)
                    if cookie_info:
                        cookies.append(cookie_info)

        except Exception as e:
            self.logger.debug(f"Erreur collecte cookies: {e}")

        return cookies

    def _parse_cookie(self, set_cookie: str) -> Optional[Dict]:
        """
        Parse un en-tête Set-Cookie
        """
        if not set_cookie:
            return None

        # Extraire le nom et la valeur
        match = re.match(r'^([^=]+)=([^;]+)', set_cookie)
        if not match:
            return None

        cookie = {
        'name': match.group(1),
        'value': match.group(2)[:50] + ('...' if len(match.group(2)) > 50 else ''),
        'attributes': {}
        }

        # Extraire les attributs
        attr_matches = re.findall(r';\s*([^=]+)(?:=([^;]+))?', set_cookie[match.end():])
        for attr_name, attr_value in attr_matches:
            cookie['attributes'][attr_name.lower()] = attr_value or True

        return cookie

    async def _analyze_cookie_attributes(self, cookie: Dict):
        """
        Analyse les attributs d'un cookie
        """
        missing = []
        present = []
        issues = []

        # Vérifier chaque attribut de sécurité
        for attr, info in self.security_attributes.items():
            if attr in cookie['attributes']:
                present.append(attr)

                # Vérifications spécifiques
                if attr == 'samesite':
                    value = cookie['attributes'][attr]
                    if value not in info['values']:
                        issues.append(f"SameSite value '{value}' not recommended (use Lax or Strict)")

                elif attr == 'domain':
                    domain = cookie['attributes'][attr]
                    if domain.startswith('.'):
                        issues.append(f"Domain '{domain}' is too permissive (wildcard)")

                elif attr == 'max-age':
                    try:
                        max_age = int(cookie['attributes'][attr])
                        if max_age > 86400 * 7: # Plus d'une semaine
                            issues.append(f"Max-Age {max_age}s is too long")
                    except:
                        pass

            else:
                if info['required']:
                    missing.append(attr)

        if missing or issues:
            severity = Severity.HIGH if 'secure' in missing or 'httponly' in missing else Severity.MEDIUM
            cvss = 7.0 if 'secure' in missing else 5.0

            vuln = Vulnerability(
            id=f"{self.wstg_id}-ATTR-{len(self.vulnerabilities)+1}",
            name="Insecure Cookie Attributes",
            description=f"Cookie '{cookie['name']}' missing security attributes",
            severity=severity,
            cvss=cvss,
            url=self.target,
            category='insecure_cookie',
            cookie_name=cookie['name'],
            missing_attributes=missing,
            issues=issues,
            evidence=f"Missing: {', '.join(missing)}. Issues: {', '.join(issues)}",
            solution=self._get_cookie_solution(missing, issues),
            references=[]
            )
            self.vulnerabilities.append(vuln)

    def _get_cookie_solution(self, missing: List[str], issues: List[str]) -> str:
        """
        Génère la solution pour les problèmes de cookie
        """
        solutions = []

        if 'secure' in missing:
            solutions.append("Ajouter le flag Secure (cookie envoyé uniquement en HTTPS)")

        if 'httponly' in missing:
            solutions.append("Ajouter le flag HttpOnly (inaccessible via JavaScript)")

        if 'samesite' in missing:
            solutions.append("Ajouter SameSite=Lax ou SameSite=Strict (protection CSRF)")

        if issues:
            for issue in issues:
                if 'Domain' in issue:
                    solutions.append("Restreindre le domaine au site uniquement (pas de wildcard)")

                if 'Max-Age' in issue:
                    solutions.append("Réduire la durée de vie du cookie (max 7 jours)")

        return "\n".join(f"- {s}" for s in solutions)

    async def _simulate_cookie_interception(self, vuln: Vulnerability) -> bool:
        """
        Simule l'interception d'un cookie (conceptuel)
        """
        # Dans un vrai test, on utiliserait un proxy
        # Ici on vérifie simplement si le site est en HTTP
        return not self.target.startswith('https')

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        "1. Ouvrez les outils développeur (F12)",
        "2. Allez dans l'onglet 'Application' → 'Cookies'",
        "3. Examinez chaque cookie:",
        " - Secure: présent uniquement en HTTPS",
        " - HttpOnly: inaccessible à JavaScript",
        " - SameSite: Lax ou Strict",
        " - Domain: restrictif",
        " - Expires/Max-Age: durée raisonnable"
        ],
        'tools': f"""
# Voir les cookies
curl -I {self.target} | grep -i set-cookie

# Vérifier les attributs
curl -sI {self.target} | grep -i set-cookie | while read c; do
        echo "$c" | grep -q "Secure" || echo " Missing Secure"
        echo "$c" | grep -q "HttpOnly" || echo " Missing HttpOnly"
        echo "$c" | grep -q "SameSite" || echo " Missing SameSite"
done

# Tester l'accès JavaScript (ouvrir dans navigateur)
# console.log(document.cookie);
        """
        }
