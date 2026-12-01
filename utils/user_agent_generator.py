# utils/user_agent_generator.py
"""
WOMA User-Agent Generator - Realistic user agent strings
Version: Production 1.0
"""

import random
from typing import Dict, List, Optional

class UserAgentGenerator:
    """
    Générateur de User-Agents réalistes
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.browsers = self._init_browsers()
        self.os_list = self._init_os()
        self.cache = []
        self.cache_size = config.get('user_agent', {}).get('cache_size', 100)
        
    def _init_browsers(self) -> Dict:
        """Initialise les données des navigateurs"""
        return {
            'chrome': {
                'name': 'Chrome',
                'versions': ['120.0.0.0', '119.0.0.0', '118.0.0.0', '117.0.0.0', '116.0.0.0', '115.0.0.0'],
                'templates': [
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36',
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36 Edg/120.0.0.0',
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36 OPR/105.0.0.0'
                ]
            },
            'firefox': {
                'name': 'Firefox',
                'versions': ['121.0', '120.0', '119.0', '118.0', '115.0', '102.0'],
                'templates': [
                    'Mozilla/5.0 ({os}; rv:{version}) Gecko/20100101 Firefox/{version}',
                    'Mozilla/5.0 ({os}; rv:{version}) Gecko/20100101 Firefox/{version}'
                ]
            },
            'safari': {
                'name': 'Safari',
                'versions': ['17.0', '16.6', '15.6', '14.1'],
                'templates': [
                    'Mozilla/5.0 ({os}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} Safari/605.1.15',
                    'Mozilla/5.0 ({os}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} Safari/605.1.15'
                ]
            },
            'edge': {
                'name': 'Edge',
                'versions': ['120.0.0.0', '119.0.0.0', '118.0.0.0'],
                'templates': [
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36 Edg/{version}',
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Safari/537.36 Edg/{version}'
                ]
            },
            'opera': {
                'name': 'Opera',
                'versions': ['105.0.0.0', '104.0.0.0', '103.0.0.0'],
                'templates': [
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_version} Safari/537.36 OPR/{version}',
                    'Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome_version} Safari/537.36 OPR/{version}'
                ]
            }
        }
    
    def _init_os(self) -> List[Dict]:
        """Initialise les données des OS"""
        return [
            {
                'name': 'Windows 10',
                'string': 'Windows NT 10.0; Win64; x64',
                'platform': 'Win32',
                'weight': 40
            },
            {
                'name': 'Windows 11',
                'string': 'Windows NT 10.0; Win64; x64',
                'platform': 'Win32',
                'weight': 30
            },
            {
                'name': 'macOS',
                'string': 'Macintosh; Intel Mac OS X 10_15_7',
                'platform': 'MacIntel',
                'weight': 15
            },
            {
                'name': 'Linux',
                'string': 'X11; Linux x86_64',
                'platform': 'Linux x86_64',
                'weight': 10
            },
            {
                'name': 'iOS',
                'string': 'iPhone; CPU iPhone OS 17_0 like Mac OS X',
                'platform': 'iPhone',
                'weight': 3
            },
            {
                'name': 'Android',
                'string': 'Linux; Android 13',
                'platform': 'Android',
                'weight': 2
            }
        ]
    
    def _get_random_os(self) -> Dict:
        """Retourne un OS aléatoire pondéré"""
        total_weight = sum(os['weight'] for os in self.os_list)
        r = random.uniform(0, total_weight)
        cumsum = 0
        for os in self.os_list:
            cumsum += os['weight']
            if r <= cumsum:
                return os
        return self.os_list[0]
    
    def _get_random_browser(self) -> Dict:
        """Retourne un navigateur aléatoire"""
        browsers = list(self.browsers.values())
        weights = [30, 25, 15, 15, 15]  # Chrome, Firefox, Safari, Edge, Opera
        return random.choices(browsers, weights=weights)[0]
    
    def generate_ua(self, browser_type: str = None, os_type: str = None) -> str:
        """
        Génère un User-Agent aléatoire
        """
        if browser_type and browser_type in self.browsers:
            browser = self.browsers[browser_type]
        else:
            browser = self._get_random_browser()
        
        if os_type:
            os_candidates = [os for os in self.os_list if os_type.lower() in os['name'].lower()]
            os_info = random.choice(os_candidates) if os_candidates else self._get_random_os()
        else:
            os_info = self._get_random_os()
        
        version = random.choice(browser['versions'])
        template = random.choice(browser['templates'])
        
        # Cas spécial pour Opera qui utilise la version Chrome
        if browser['name'] == 'Opera':
            chrome_version = version.replace('105', '120').replace('104', '119').replace('103', '118')
            ua = template.format(os=os_info['string'], version=version, chrome_version=chrome_version)
        else:
            ua = template.format(os=os_info['string'], version=version)
        
        return ua
    
    def get_random_ua(self) -> str:
        """
        Retourne un User-Agent aléatoire (avec cache)
        """
        if self.cache:
            return random.choice(self.cache)
        return self.generate_ua()
    
    def get_ua_by_browser(self, browser: str) -> str:
        """
        Retourne un User-Agent pour un navigateur spécifique
        """
        return self.generate_ua(browser_type=browser)
    
    def get_ua_by_os(self, os_name: str) -> str:
        """
        Retourne un User-Agent pour un OS spécifique
        """
        return self.generate_ua(os_type=os_name)
    
    def get_ua_list(self, count: int = 10) -> List[str]:
        """
        Génère une liste de User-Agents
        """
        return [self.generate_ua() for _ in range(count)]
    
    def get_mobile_ua(self) -> str:
        """
        Génère un User-Agent mobile
        """
        mobile_os = [os for os in self.os_list if os['name'] in ['iOS', 'Android']]
        os_info = random.choice(mobile_os)
        
        if 'iOS' in os_info['name']:
            return self.generate_ua(browser_type='safari', os_type='iOS')
        else:
            return self.generate_ua(browser_type='chrome', os_type='Android')
    
    def get_bot_ua(self) -> str:
        """
        Génère un User-Agent de bot
        """
        bots = [
            'Googlebot/2.1 (+http://www.google.com/bot.html)',
            'Bingbot/2.0 (+http://www.bing.com/bingbot.htm)',
            'Slackbot-LinkExpanding (+https://api.slack.com/robots)',
            'Twitterbot/1.0',
            'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
            'Discordbot/2.0 (+https://discordapp.com)'
        ]
        return random.choice(bots)
    
    def clear_cache(self):
        """Vide le cache"""
        self.cache = []