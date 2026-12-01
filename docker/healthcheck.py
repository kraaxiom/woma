"""Healthcheck Docker pour WOMA — un 401 (auth requise) compte comme « vivant »,
seule l'absence de réponse ou une erreur serveur (5xx) est considérée en échec."""
import sys
import urllib.error
import urllib.request

try:
    resp = urllib.request.urlopen('http://127.0.0.1:5000/', timeout=3)
    sys.exit(0 if resp.status < 500 else 1)
except urllib.error.HTTPError as e:
    sys.exit(0 if e.code < 500 else 1)
except Exception:
    sys.exit(1)
