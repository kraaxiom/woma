# packaging/make_icon.py — Génère l'icône Windows de WOMA à partir du logo officiel.
#
# Usage : .venv\Scripts\python.exe packaging\make_icon.py
# Entrée : packaging/assets/woma-logo.jpg (logo complet, fond blanc)
# Sortie : packaging/assets/woma.ico (16 à 256 px) + woma-icon.png (aperçu)
#
# Seul l'emblème rond est gardé : le texte « WOMA / WEB SECURITY SCANNER »
# serait illisible en 16×16 dans la barre des tâches. Le fond blanc extérieur
# est rendu transparent (remplissage depuis les bords uniquement : les éléments
# blancs internes du logo, comme l'anneau et le « W », sont conservés).
# Outil de build uniquement : utilise Pillow déjà présent dans le .venv.

from pathlib import Path
from PIL import Image, ImageChops, ImageDraw, ImageFilter

ASSETS = Path(__file__).resolve().parent / 'assets'
SRC = ASSETS / 'woma-logo.jpg'
ICO = ASSETS / 'woma.ico'
PNG = ASSETS / 'woma-icon.png'
SIZES = [16, 24, 32, 48, 64, 128, 256]
CLOSE_KERNEL = 21   # taille (impaire) du filtre qui rebouche l'anneau blanc interne


def emblem_bbox(img: Image.Image):
    """Boîte englobante de l'emblème : pixels nettement colorés/sombres situés
    au-dessus du texte (le texte commence vers 63 % de la hauteur)."""
    w, h = img.size
    top_zone = img.crop((0, 0, w, int(h * 0.63))).convert('L')
    mask = top_zone.point(lambda v: 255 if v < 200 else 0)
    return mask.getbbox()


def main():
    img = Image.open(SRC).convert('RGB')
    left, top, right, bottom = emblem_bbox(img)
    # Carré centré sur l'emblème, avec une petite marge
    side = int(max(right - left, bottom - top) * 1.06)
    cx, cy = (left + right) // 2, (top + bottom) // 2
    box = (cx - side // 2, cy - side // 2, cx - side // 2 + side, cy - side // 2 + side)
    emblem = img.crop(box)

    # Masque du fond : remplissage depuis les 4 coins sur les pixels quasi blancs
    marker = (255, 0, 255)
    work = emblem.copy()
    for corner in [(0, 0), (side - 1, 0), (0, side - 1), (side - 1, side - 1)]:
        ImageDraw.floodfill(work, corner, marker, thresh=60)
    r, g, b = work.split()
    bg = ImageChops.multiply(ImageChops.multiply(
        r.point(lambda v: 255 if v == marker[0] else 0),
        g.point(lambda v: 255 if v == marker[1] else 0)),
        b.point(lambda v: 255 if v == marker[2] else 0))
    # L'anneau blanc du logo est ouvert : le remplissage s'y engouffre. Une
    # fermeture morphologique (dilatation puis érosion) rebouche ces fins traits
    # blancs internes sans déborder du contour réel du logo.
    opaque = Image.eval(bg, lambda v: 255 - v)
    # Ouverture légère d'abord : supprime les points isolés dus à la compression JPEG
    opaque = opaque.filter(ImageFilter.MinFilter(3)).filter(ImageFilter.MaxFilter(3))
    k = CLOSE_KERNEL
    alpha = opaque.filter(ImageFilter.MaxFilter(k)).filter(ImageFilter.MinFilter(k))
    # Bord adouci pour éviter un contour crénelé
    alpha = alpha.filter(ImageFilter.GaussianBlur(1.0))

    rgba = emblem.convert('RGBA')
    rgba.putalpha(alpha)
    rgba = rgba.resize((256, 256), Image.LANCZOS)
    rgba.save(PNG)
    rgba.save(ICO, sizes=[(s, s) for s in SIZES])
    print(f'Emblème {box} → {ICO.name} ({", ".join(map(str, SIZES))} px)')


if __name__ == '__main__':
    main()
