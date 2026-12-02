# core/renderer.py
"""
WOMA JS Render Engine — Rendu headless pour les sites dynamiques (SPA)
=====================================================================
Charge réellement chaque page dans un navigateur Chromium headless
(Playwright), exécute le JavaScript, et CAPTURE TOUTES les requêtes
réseau (images, appels API, chunks JS chargés dynamiquement) + les
liens du DOM rendu.

C'est le SEUL moyen de découvrir les ressources d'une application à
rendu côté client (React/Vue/Angular…), invisibles en HTTP pur.

Fonctionne aussi bien sur les sites classiques (non-SPA) : dans ce cas
il capture simplement les mêmes ressources qu'un crawl, en plus fiable.

⚠️  Dépendance optionnelle : si Playwright n'est pas installé, le mode
    est ignoré proprement (le reste de la cartographie fonctionne).
    Installation :  pip install playwright  &&  playwright install chromium
"""

import asyncio
import re
from typing import List, Set, Optional
from urllib.parse import urlparse

from utils.logger import get_logger


class RenderEngine:
    """Rendu headless + capture réseau via Playwright/Chromium."""

    def __init__(self, user_agent: Optional[str] = None, logger=None, identity: Optional[dict] = None):
        self.user_agent = user_agent
        self.logger = logger or get_logger().getChild('Render')
        # Identité de rendu cohérente (geolocation/locale/timezone_id) — voir
        # core/geo_coherence.render_identity(config). None = comportement par défaut.
        self.identity = identity or {}

    @staticmethod
    def available() -> bool:
        """Vrai si Playwright est installé."""
        try:
            import playwright  # noqa: F401
            return True
        except Exception:
            return False

    async def render_urls(self, base: str, urls: List[str],
                          max_pages: int = 40, per_page_timeout: float = 15.0) -> Set[str]:
        """
        Rend chaque URL et renvoie l'ensemble des chemins (même origine)
        capturés (requêtes réseau + liens du DOM rendu).
        """
        found: Set[str] = set()
        try:
            from playwright.async_api import async_playwright
        except Exception:
            self.logger.warning("   [render] Playwright non installé — mode --render ignoré.")
            self.logger.warning("   [render] Pour l'activer : pip install playwright && playwright install chromium")
            return found

        netloc = urlparse(base).netloc
        urls = list(dict.fromkeys(urls))[:max_pages]   # dédup + borne
        self.logger.info(f"🎭 Rendu JavaScript (Chromium headless) de {len(urls)} route(s)...")

        def add_url(u: str):
            try:
                pu = urlparse(u)
                if pu.netloc == netloc and pu.path and pu.path != '/':
                    found.add(re.sub(r'/{2,}', '/', pu.path))
            except Exception:
                pass

        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    args=['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'])
                ctx_args = {'ignore_https_errors': True}
                if self.user_agent:
                    ctx_args['user_agent'] = self.user_agent
                # Cohérence d'identité par pays : géolocalisation, fuseau, locale
                # (alignés sur l'IP de sortie). Sans fuite : tout est local au contexte.
                ident = self.identity or {}
                if ident.get('geolocation'):
                    ctx_args['geolocation'] = ident['geolocation']
                    ctx_args['permissions'] = ['geolocation']
                if ident.get('timezone_id'):
                    ctx_args['timezone_id'] = ident['timezone_id']
                if ident.get('locale'):
                    ctx_args['locale'] = ident['locale']
                context = await browser.new_context(**ctx_args)

                sem = asyncio.Semaphore(4)   # 4 pages en parallèle max

                async def render_one(url: str):
                    async with sem:
                        page = await context.new_page()
                        # Capturer chaque requête et réponse réseau
                        page.on('request', lambda req: add_url(req.url))
                        page.on('response', lambda resp: add_url(resp.url))
                        try:
                            await page.goto(url, wait_until='networkidle',
                                            timeout=int(per_page_timeout * 1000))
                            await page.wait_for_timeout(1200)   # laisser le JS finir
                            # Liens/ressources du DOM rendu (après exécution JS)
                            hrefs = await page.eval_on_selector_all(
                                '[href],[src],[data-src]',
                                'els => els.map(e => e.href || e.src || e.getAttribute("data-src"))')
                            for h in (hrefs or []):
                                if h:
                                    add_url(h)
                        except Exception as e:
                            self.logger.debug(f"render {url}: {e}")
                        finally:
                            try:
                                await page.close()
                            except Exception:
                                pass

                await asyncio.gather(*[render_one(u) for u in urls])
                await context.close()
                await browser.close()
        except Exception as e:
            self.logger.error(f"   [render] Erreur navigateur : {e}")
            self.logger.warning("   [render] Si Chromium manque : playwright install chromium")

        self.logger.info(f"   [+] Rendu terminé : {len(found)} ressources capturées")
        return found
