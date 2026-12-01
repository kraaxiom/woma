# modules/conf/conf_11.py
"""
WSTG-CONF-11: Test Cloud Storage
OWASP Web Security Testing Guide v4.2
Version: Production 1.0
"""

import re
import json
from typing import List, Dict, Optional
import urllib.parse
import xml.etree.ElementTree as ET

from modules.base import BaseModule, Vulnerability, Severity
from utils.payload_loader import load_payloads
from core.exceptions import ModuleExecutionError

class WSTG_CONF_11(BaseModule):
    """
    Module de test des stockages cloud
    Vérifie la configuration des buckets S3, Azure Blob, etc.
    """

    def __init__(self, target: str, config: Dict):
        super().__init__(target, config)
        self.name = "Test Cloud Storage"
        self.wstg_id = "WSTG-CONF-11"
        self.description = "Test cloud storage configuration (S3, Azure Blob, etc.)"

        # Patterns de buckets cloud
        self.cloud_patterns = {
        'aws': {
        'patterns': [
        r'[a-zA-Z0-9._-]+\.s3\.amazonaws\.com',
        r's3-[a-zA-Z0-9-]+\.amazonaws\.com/[a-zA-Z0-9._-]+',
        r'[a-zA-Z0-9._-]+\.s3-website[-.][a-zA-Z0-9-]+\.amazonaws\.com'
        ],
        'listing_indicator': '<ListBucketResult',
        'error_indicator': '<Error><Code>NoSuchBucket',
        'public_indicator': 'AllAccessDisabled',
        'service': 'AWS S3'
        },
        'azure': {
        'patterns': [
        r'[a-zA-Z0-9.-]+\.blob\.core\.windows\.net',
        r'[a-zA-Z0-9.-]+\.file\.core\.windows\.net',
        r'[a-zA-Z0-9.-]+\.queue\.core\.windows\.net',
        r'[a-zA-Z0-9.-]+\.table\.core\.windows\.net'
        ],
        'listing_indicator': 'EnumerationResults',
        'error_indicator': '<Error><Code>ContainerNotFound',
        'public_indicator': 'PublicAccessNotPermitted',
        'service': 'Azure Blob'
        },
        'gcp': {
        'patterns': [
        r'storage\.googleapis\.com/[a-zA-Z0-9._-]+',
        r'[a-zA-Z0-9._-]+\.storage\.googleapis\.com'
        ],
        'listing_indicator': '<ListBucketResult',
        'error_indicator': 'NoSuchBucket',
        'public_indicator': 'AccessDenied',
        'service': 'Google Cloud Storage'
        },
        'digitalocean': {
        'patterns': [
        r'[a-zA-Z0-9._-]+\.digitaloceanspaces\.com'
        ],
        'listing_indicator': '<ListBucketResult',
        'error_indicator': 'NoSuchBucket',
        'service': 'DigitalOcean Spaces'
        },
        'backblaze': {
        'patterns': [
        r'[a-zA-Z0-9._-]+\.s3\.us-west-\.backblazeb2\.com'
        ],
        'listing_indicator': '<ListBucketResult',
        'error_indicator': 'NoSuchBucket',
        'service': 'Backblaze B2'
        }
        }

        # Noms de buckets courants (limité pour performance)
        self.common_bucket_names = [
        'backup', 'data', 'static', 'uploads', 'public',
        'prod', 'dev', 'test', 'staging', 'assets',
        # (truncated for scan performance)
        'database', 'db', 'mysql', 'postgres', 'redis',
        'code', 'source', 'src', 'build', 'dist', 'release',
        'app', 'application', 'web', 'site', 'website',
        'user-uploads', 'user-content', 'profile-pics',
        'avatars', 'thumbnails', 'cache', 'temp', 'tmp'
        ]

    async def scan(self) -> List[Vulnerability]:
        """
        Mode scan - Détection des buckets cloud mal configurés
        """
        self.logger.info(f" Scan Cloud Storage sur {self.target}")

        try:
            # 1. Chercher des URLs de buckets dans le code
            await self._find_bucket_urls()

            # 2. Tester les noms de buckets courants
            await self._test_common_buckets()

            # 3. Vérifier les permissions des buckets trouvés
            await self._check_bucket_permissions()

            return self.vulnerabilities

        except Exception as e:
            self.logger.error(f"Erreur lors du scan: {e}")
            raise ModuleExecutionError(self.wstg_id, str(e))

    async def exploit(self) -> List[Vulnerability]:
        """
        Mode exploitation - Liste et téléchargement de fichiers
        """
        self.logger.info(f" Exploitation Cloud Storage sur {self.target}")

        confirmed = []

        for vuln in self.vulnerabilities:
            if vuln.category == 'public_bucket':
                # Lister les fichiers du bucket
                files = await self._list_bucket_files(vuln)

                if files:
                    vuln.confirmed = True
                    vuln.severity = Severity.CRITICAL
                    vuln.cvss = 9.0
                    vuln.exposed_files = files[:20]
                    vuln.manual_check = self._get_manual_verification(vuln)
                    confirmed.append(vuln)

        return confirmed

    async def _find_bucket_urls(self):
        """
        Cherche des URLs de buckets dans le code source
        """
        try:
            response, status, headers = await self.http.get(self.target)

            for cloud, config in self.cloud_patterns.items():
                for pattern in config['patterns']:
                    matches = re.findall(pattern, response)
                    for match in matches:
                        # Nettoyer l'URL
                        bucket_url = match if match.startswith('http') else f"https://{match}"

                        vuln = Vulnerability(
                        id=f"{self.wstg_id}-URL-{len(self.vulnerabilities)+1}",
                        name="Cloud Storage URL Found",
                        description=f"Potential {config['service']} URL found in source",
                        severity=Severity.INFO,
                        cvss=0.0,
                        url=self.target,
                        category='bucket_url',
                        bucket_url=bucket_url,
                        cloud_service=config['service'],
                        evidence=f"Found: {match}",
                        solution="Check if this bucket should be publicly accessible",
                        references=[]
                        )
                        self.vulnerabilities.append(vuln)

        except Exception as e:
            self.logger.debug(f"Erreur recherche buckets: {e}")

    async def _test_common_buckets(self):
        """
        Teste les noms de buckets courants sur différents providers (parallélisé)
        """
        import asyncio
        tasks = []
        for cloud, config in self.cloud_patterns.items():
            for bucket_name in self.common_bucket_names[:10]:
                if cloud == 'aws':
                    tasks.append(self._test_bucket(f"https://{bucket_name}.s3.amazonaws.com", config, bucket_name))
                    tasks.append(self._test_bucket(f"https://s3.amazonaws.com/{bucket_name}", config, bucket_name))
                elif cloud == 'azure':
                    tasks.append(self._test_bucket(f"https://{bucket_name}.blob.core.windows.net", config, bucket_name))
                elif cloud == 'gcp':
                    tasks.append(self._test_bucket(f"https://storage.googleapis.com/{bucket_name}", config, bucket_name))
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _test_bucket(self, bucket_url: str, config: Dict, bucket_name: str):
        """
        Teste un bucket spécifique
        """
        try:
            response, status, headers = await self.http.get(bucket_url)

            # Analyser la réponse
            analysis = self._analyze_bucket_response(response, status, config)

            if analysis['exists']:
                severity = Severity.CRITICAL if analysis['public'] else Severity.MEDIUM
                cvss = 9.0 if analysis['public'] else 5.0

                vuln = Vulnerability(
                id=f"{self.wstg_id}-BUCKET-{len(self.vulnerabilities)+1}",
                name=f"{config['service']} Bucket Found",
                description=f"Bucket {bucket_name} exists on {config['service']}",
                severity=severity,
                cvss=cvss,
                url=bucket_url,
                category='public_bucket' if analysis['public'] else 'private_bucket',
                bucket_name=bucket_name,
                cloud_service=config['service'],
                public=analysis['public'],
                listing=analysis['listing'],
                evidence=analysis['evidence'],
                solution=self._get_bucket_solution(analysis),
                references=[]
                )
                self.vulnerabilities.append(vuln)

        except Exception:
            pass

    def _analyze_bucket_response(self, response: str, status: int, config: Dict) -> Dict:
        """
        Analyse la réponse d'un bucket
        """
        analysis = {
        'exists': False,
        'public': False,
        'listing': False,
        'evidence': f"HTTP {status}"
        }

        if status == 200:
            analysis['exists'] = True

            # Vérifier si le bucket est public
            if config.get('error_indicator') not in response:
                analysis['public'] = True

                # Vérifier si le listing est activé
                if config.get('listing_indicator') in response:
                    analysis['listing'] = True
                    analysis['evidence'] += " - Directory listing enabled"

        elif status == 403:
            # Accès interdit - bucket existe mais privé
            analysis['exists'] = True
            analysis['evidence'] += " - Access forbidden (private bucket)"

        elif status == 404:
            # Bucket n'existe pas
            analysis['exists'] = False
            analysis['evidence'] += " - Bucket not found"

        return analysis

    async def _check_bucket_permissions(self):
        """
        Vérifie les permissions des buckets trouvés
        """
        for vuln in self.vulnerabilities:
            if vuln.category == 'bucket_url' and hasattr(vuln, 'bucket_url'):
                try:
                    # Tester l'écriture (PUT)
                    test_file = f"{vuln.bucket_url}/woma-test.txt"
                    response, status, headers = await self.http.request(
                    'PUT',
                    test_file,
                    data='WOMA security test',
                    headers={'Content-Type': 'text/plain'}
                    )

                    if status in [200, 201, 204]:
                        vuln.writable = True
                        vuln.severity = Severity.CRITICAL
                        vuln.cvss = 9.5
                        vuln.category = 'writable_bucket'

                        # Tester le listing
                        response, status, headers = await self.http.get(vuln.bucket_url + '/')

                        if 'ListBucketResult' in response or 'Contents' in response:
                            vuln.listing = True

                except Exception:
                    continue

    async def _list_bucket_files(self, vuln: Vulnerability) -> List[str]:
        """
        Liste les fichiers d'un bucket public
        """
        files = []

        try:
            response, status, headers = await self.http.get(vuln.url)

            # Parser la réponse XML (S3)
            if '<ListBucketResult' in response:
                try:
                    root = ET.fromstring(response)
                    for contents in root.findall('.//Contents'):
                        key = contents.find('Key')
                        if key is not None and key.text:
                            files.append({
                            'key': key.text,
                            'url': f"{vuln.url.rstrip('/')}/{key.text}"
                            })
                except:
                    pass

            # Parser le listing simple
            elif 'href=' in response:
                links = re.findall(r'href="([^"]+)"', response)
                for link in links:
                    if not link.startswith('?'):
                        files.append({
                        'key': link,
                        'url': urllib.parse.urljoin(vuln.url, link)
                        })

        except Exception:
            pass

        return files

    def _extract_domain(self, url: str) -> str:
        """
        Extrait le domaine de l'URL
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        if ':' in domain:
            domain = domain.split(':')[0]
        return domain

    def _get_bucket_solution(self, analysis: Dict) -> str:
        """
        Retourne la solution basée sur l'analyse
        """
        if analysis.get('public'):
            return """
            Bucket public détecté - Actions immédiates:

            1. Restreindre l'accès public:
            - AWS S3: Modifier la bucket policy
            - Azure: Configurer le pare-feu
            - GCP: Définir des permissions IAM appropriées

            2. Vérifier les données exposées:
            - Lister tous les fichiers
            - Identifier les données sensibles
            - Supprimer ou protéger les données exposées

            3. Activer les logs d'accès:
            - Surveiller les accès non autorisés
            - Auditer régulièrement

            4. Bonnes pratiques:
            - Utiliser des URLs pré-signées pour l'accès temporaire
            - Activer le chiffrement
            - Mettre en place des versions
            """
        else:
            return """
            Bucket privé mais vérifier:

            1. Configuration correcte des permissions
            2. Absence de données sensibles
            3. Logs d'accès activés
            4. Versioning activé
            5. Chiffrement activé
            """

    def _get_manual_verification(self, vuln: Vulnerability) -> Dict:
        """
        Génère les instructions de vérification manuelle
        """
        return {
        'title': f"Vérification manuelle - {vuln.name}",
        'steps': [
        f"1. Accédez au bucket: {vuln.url}",
        "2. Essayez de lister les fichiers:",
        f" aws s3 ls s3://{vuln.bucket_name} --no-sign-request",
        "3. Téléchargez un fichier:",
        f" wget {vuln.url}/fichier.txt",
        "4. Testez l'écriture:",
        f" echo test | aws s3 cp - s3://{vuln.bucket_name}/test.txt --no-sign-request",
        "5. Vérifiez les fichiers sensibles"
        ],
        'tools': f"""
        # AWS CLI (bucket public)
        aws s3 ls s3://{getattr(vuln, 'bucket_name', 'bucket')} --no-sign-request

        # Azure CLI
        az storage blob list --container-name {getattr(vuln, 'bucket_name', 'container')} --account-name {getattr(vuln, 'bucket_name', 'account')} --public-access

        # gsutil (GCP)
        gsutil ls gs://{getattr(vuln, 'bucket_name', 'bucket')}

        # curl
        curl {vuln.url}/
        curl {vuln.url}/fichier.txt

        # Test PUT
        curl -X PUT -d 'test' {vuln.url}/test.txt
        """
        }
