# config/version.py — Version de WOMA (source unique côté application).
#
# Utilisée par l'API (/api/test, /api/version) et par le système de mise à jour
# (core/updater.py) pour se comparer au manifeste publié sur le site.
# À incrémenter à chaque nouvelle version livrée (voir aussi packaging/woma.iss
# et packaging/build_windows.ps1 qui portent la version du fichier/installeur).

WOMA_VERSION = "1.1.0"
