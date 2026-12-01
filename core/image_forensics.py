# core/image_forensics.py
"""
WOMA - Analyse forensique d'image distante (kra img-scan)
Version: Production 1.0

Objectif : télécharger une image donnée par URL et en extraire TOUTES les
métadonnées embarquées (EXIF, GPS, logiciel, appareil, dates) — le
"file inspector" équivalent pour les images. Cas d'usage OSINT/pentest
classique : une photo mise en ligne sans nettoyage EXIF peut révéler la
position GPS exacte de la prise de vue, le modèle d'appareil, l'utilisateur
système (certains logiciels d'édition embarquent un chemin de fichier local
dans le champ "Software"/"Artist"), etc.

Philosophie WOMA inchangée : jamais de métadonnée inventée. Une image sans
EXIF (très courant — la plupart des CMS/CDN nettoient les métadonnées au
redimensionnement) donne un résultat honnêtement vide, pas une supposition.
"""

import hashlib
import io
import re
from typing import Dict, Optional
from urllib.parse import urlparse

from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS

# Limite de taille — kra img-scan est un outil d'inspection ponctuelle d'UNE
# image, pas un outil de téléchargement de masse. Évite qu'une URL renvoyant
# un fichier énorme (ou un flux infini) ne bloque le scan.
MAX_IMAGE_SIZE = 30 * 1024 * 1024  # 30 Mo


def _normalize_url(raw: str) -> str:
    raw = (raw or '').strip()
    if not raw:
        raise ValueError("URL d'image manquante.")
    if '://' not in raw:
        raw = 'https://' + raw
    parsed = urlparse(raw)
    if not parsed.netloc:
        raise ValueError(f"URL invalide : « {raw} ».")
    return raw


def _dms_to_decimal(dms, ref: str) -> Optional[float]:
    """Convertit un tuple EXIF (degrés, minutes, secondes) en décimal signé."""
    try:
        degrees, minutes, seconds = dms
        value = float(degrees) + float(minutes) / 60.0 + float(seconds) / 3600.0
        if ref in ('S', 'W'):
            value = -value
        return round(value, 7)
    except Exception:
        return None


def _extract_gps(gps_raw: Dict) -> Optional[Dict]:
    """Décode le sous-dictionnaire GPSInfo brut (clés numériques EXIF) vers
    des champs lisibles + coordonnées décimales prêtes à coller dans une carte."""
    if not gps_raw:
        return None
    named = {GPSTAGS.get(k, k): v for k, v in gps_raw.items()}

    lat = named.get('GPSLatitude')
    lat_ref = named.get('GPSLatitudeRef', 'N')
    lon = named.get('GPSLongitude')
    lon_ref = named.get('GPSLongitudeRef', 'E')

    if not lat or not lon:
        return None

    latitude = _dms_to_decimal(lat, lat_ref)
    longitude = _dms_to_decimal(lon, lon_ref)
    if latitude is None or longitude is None:
        return None

    result = {
        'latitude': latitude,
        'longitude': longitude,
        'latitude_ref': lat_ref,
        'longitude_ref': lon_ref,
        'maps_url': f"https://www.google.com/maps?q={latitude},{longitude}",
    }

    altitude = named.get('GPSAltitude')
    if altitude is not None:
        try:
            alt_val = float(altitude)
            alt_ref = named.get('GPSAltitudeRef', 0)
            if alt_ref in (1, b'\x01'):
                alt_val = -alt_val
            result['altitude_m'] = round(alt_val, 2)
        except Exception:
            pass

    timestamp = named.get('GPSTimeStamp')
    datestamp = named.get('GPSDateStamp')
    if timestamp and datestamp:
        try:
            h, m, s = timestamp
            result['gps_datetime_utc'] = f"{datestamp} {int(h):02d}:{int(m):02d}:{int(s):02d} UTC"
        except Exception:
            pass

    return result


# Champs EXIF particulièrement révélateurs, remontés en évidence séparée même
# si le reste des métadonnées est déjà listé — évite de les noyer dans un
# grand dictionnaire brut.
_NOTABLE_TAGS = {
    'Make': 'Fabricant appareil', 'Model': 'Modèle appareil',
    'Software': 'Logiciel', 'DateTime': 'Date de modification',
    'DateTimeOriginal': 'Date de prise de vue', 'DateTimeDigitized': 'Date de numérisation',
    'Artist': 'Auteur', 'Copyright': 'Copyright', 'ImageDescription': 'Description',
    'LensModel': 'Modèle objectif', 'BodySerialNumber': 'N° série boîtier',
    'OwnerName': 'Nom propriétaire', 'CameraOwnerName': 'Propriétaire appareil',
    'HostComputer': 'Ordinateur hôte',
}


def _extract_exif(img: Image.Image) -> Dict:
    exif_data = {}
    notable = {}
    gps = None

    try:
        raw_exif = img.getexif()
    except Exception:
        raw_exif = None

    if raw_exif:
        for tag_id, value in raw_exif.items():
            tag_name = TAGS.get(tag_id, str(tag_id))

            if tag_name == 'GPSInfo':
                try:
                    gps_ifd = raw_exif.get_ifd(tag_id)
                    gps = _extract_gps(gps_ifd)
                except Exception:
                    pass
                continue

            if isinstance(value, bytes):
                try:
                    value = value.decode('utf-8', errors='replace').strip('\x00').strip()
                except Exception:
                    value = repr(value)
            else:
                value = str(value).strip()

            if not value:
                continue
            exif_data[tag_name] = value
            if tag_name in _NOTABLE_TAGS:
                notable[_NOTABLE_TAGS[tag_name]] = value

    return {'gps': gps, 'notable': notable, 'all_tags': exif_data}


def _parse_xmp_coord(raw: str) -> Optional[float]:
    """XMP encode généralement les coordonnées GPS en degrés,minutes décimales
    + hémisphère ("48,51.4933N" — format Adobe) plutôt qu'en degrés décimaux
    purs. Gère les deux formes rencontrées en pratique."""
    if not raw:
        return None
    raw = raw.strip()
    m = re.match(r'^(-?\d+),(\d+(?:\.\d+)?)([NSEW])$', raw)
    if m:
        degrees, minutes, hemi = m.groups()
        value = float(degrees) + float(minutes) / 60.0
        if hemi in ('S', 'W'):
            value = -value
        return round(value, 7)
    m2 = re.match(r'^(-?\d+(?:\.\d+)?)([NSEW])?$', raw)
    if m2:
        value, hemi = m2.groups()
        value = float(value)
        if hemi in ('S', 'W'):
            value = -abs(value)
        return round(value, 7)
    return None


# Champs XMP (RDF) notables — repris même quand l'EXIF classique n'en dit
# rien, car de nombreux logiciels (Lightroom, Photoshop, certains CMS)
# écrivent l'auteur/la description/la position UNIQUEMENT en XMP.
_XMP_FIELD_PATTERNS = {
    'Auteur (XMP)': r'dc:creator[^>]*>\s*<rdf:Seq>\s*<rdf:li[^>]*>([^<]+)</rdf:li>|dc:creator="([^"]+)"',
    'Description (XMP)': r'dc:description[^>]*>\s*<rdf:Alt>\s*<rdf:li[^>]*>([^<]+)</rdf:li>|dc:description="([^"]+)"',
    'Droits (XMP)': r'dc:rights[^>]*>\s*<rdf:Alt>\s*<rdf:li[^>]*>([^<]+)</rdf:li>|dc:rights="([^"]+)"',
    'Outil de création (XMP)': r'xmp:CreatorTool="([^"]+)"',
    'Crédit (XMP)': r'photoshop:Credit="([^"]+)"',
    'Localisation (XMP)': r'Iptc4xmpCore:Location="([^"]+)"',
    'Ville (XMP)': r'photoshop:City="([^"]+)"',
    'Pays (XMP)': r'photoshop:Country="([^"]+)"',
}


def _extract_xmp(data: bytes) -> Dict:
    """Extrait un sous-ensemble utile du bloc XMP (texte RDF/XML embarqué,
    séparé de l'EXIF classique). Analyse par expressions régulières
    volontairement légère — WOMA n'a pas besoin d'un parseur RDF complet
    pour les quelques champs OSINT pertinents (position, auteur, outil)."""
    result = {'gps': None, 'fields': {}}
    try:
        xmp_start = data.find(b'<x:xmpmeta')
        xmp_end = data.find(b'</x:xmpmeta>')
        if xmp_start == -1 or xmp_end == -1:
            return result
        xmp_text = data[xmp_start:xmp_end + 12].decode('utf-8', errors='replace')
    except Exception:
        return result

    lat_m = re.search(r'exif:GPSLatitude="([^"]+)"', xmp_text)
    lon_m = re.search(r'exif:GPSLongitude="([^"]+)"', xmp_text)
    if lat_m and lon_m:
        lat = _parse_xmp_coord(lat_m.group(1))
        lon = _parse_xmp_coord(lon_m.group(1))
        if lat is not None and lon is not None:
            result['gps'] = {
                'latitude': lat, 'longitude': lon,
                'latitude_ref': 'N' if lat >= 0 else 'S',
                'longitude_ref': 'E' if lon >= 0 else 'W',
                'maps_url': f"https://www.google.com/maps?q={lat},{lon}",
                'source': 'XMP',
            }

    for label, pattern in _XMP_FIELD_PATTERNS.items():
        m = re.search(pattern, xmp_text)
        if m:
            value = next((g for g in m.groups() if g), None)
            if value:
                result['fields'][label] = value.strip()

    return result


async def analyze(url: str, http_client, progress_cb=None) -> Dict:
    url = _normalize_url(url)
    if progress_cb:
        progress_cb(f"[IMG] Téléchargement de {url}...")

    data, status, headers = await http_client.get_bytes(url)

    if status != 200:
        raise RuntimeError(f"Impossible de télécharger l'image (HTTP {status}).")
    if not data:
        raise RuntimeError("Réponse vide — aucune image récupérée.")
    if len(data) > MAX_IMAGE_SIZE:
        raise RuntimeError(
            f"Image trop volumineuse ({len(data) // (1024*1024)} Mo) — "
            f"kra img-scan se limite à {MAX_IMAGE_SIZE // (1024*1024)} Mo."
        )

    # dict(response.headers) d'aiohttp préserve la casse d'origine ("Content-Type",
    # pas "content-type") — recherche insensible à la casse pour ne pas rater
    # l'en-tête selon la façon dont le serveur distant l'a capitalisé.
    headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
    content_type = (headers_lower.get('content-type') or '').split(';')[0].strip()

    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception as e:
        raise RuntimeError(
            f"Fichier non reconnu comme une image exploitable ({e}). "
            f"Content-Type annoncé par le serveur : {content_type or 'inconnu'}."
        )

    if progress_cb:
        progress_cb("[IMG] Extraction des métadonnées EXIF...")

    exif = _extract_exif(img)
    xmp = _extract_xmp(data)
    sha256 = hashlib.sha256(data).hexdigest()

    # L'EXIF est la source la plus fiable/normée pour le GPS ; le XMP ne sert
    # de source qu'en son absence — jamais les deux affichés comme si elles
    # pouvaient diverger silencieusement, et toujours honnête sur l'origine
    # (voir gps['source']) puisqu'un même fichier peut en théorie contenir
    # deux jeux de coordonnées différents.
    gps = exif['gps'] or xmp['gps']
    if gps and 'source' not in gps:
        gps['source'] = 'EXIF'

    notable = dict(exif['notable'])
    notable.update({k: v for k, v in xmp['fields'].items() if k not in notable})

    has_metadata = bool(exif['all_tags']) or bool(xmp['fields']) or bool(xmp['gps'])

    result = {
        'url': url,
        'content_type': content_type,
        'format': img.format,
        'mode': img.mode,
        'width': img.width,
        'height': img.height,
        'file_size': len(data),
        'sha256': sha256,
        'gps': gps,
        'notable_metadata': notable,
        'all_exif_tags': exif['all_tags'],
        'xmp_fields': xmp['fields'],
        'has_exif': bool(exif['all_tags']),
        'has_xmp': bool(xmp['fields']) or bool(xmp['gps']),
        'note': (
            "Aucune métadonnée EXIF ni XMP trouvée dans cette image — soit elle n'en a "
            "jamais contenu, soit elle a été nettoyée (redimensionnement CDN, export web, "
            "réseau social...). Absence de preuve n'est pas preuve d'absence côté "
            "original, mais aucune métadonnée n'est présente dans CE fichier précis."
            if not has_metadata else
            "Métadonnées extraites directement du fichier téléchargé (EXIF"
            + (" + XMP" if xmp['fields'] or xmp['gps'] else "")
            + ") — jamais déduites."
        ),
    }
    return result
