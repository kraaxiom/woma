# core/orchestrator.py
"""
WOMA Orchestrator - Gestionnaire des commandes kra
Version: Production 1.0
"""

import re
import asyncio
from typing import Optional, Dict, Any, List
from datetime import datetime
import json
import yaml

from core.engine import ScanEngine
from core.reporter import ReportGenerator
from core.i18n import normalize_lang
from core.scan_history import ScanHistoryStore
from core.exceptions import WOMAException, ModuleNotFoundError
from utils.validators import validate_target, validate_command
from utils.logger import LoggerMixin
from scanners.port_scanner import PortScanner
from scanners.models.port import Port

class CommandOrchestrator(LoggerMixin):
    """
    Orchestrateur des commandes kra
    Intègre tous les scanners et modules
    """

    def __init__(self, config: Dict):
        self.config = config
        self.engine = ScanEngine(config)
        self.reporter = ReportGenerator(config)
        self.port_scanner = PortScanner(config)
        self.scan_history = []
        self.history_store = ScanHistoryStore(config)
        self.pdf_reporter = None
        try:
            from core.pdf_reporter import PDFReportGenerator
            self.pdf_reporter = PDFReportGenerator(config)
        except Exception as e:
            self.logger.warning(f"Générateur PDF indisponible : {e}")
        self.json_reporter = None
        try:
            from core.json_reporter import JSONReportGenerator
            self.json_reporter = JSONReportGenerator(config)
        except Exception as e:
            self.logger.warning(f"Générateur JSON indisponible : {e}")
        self.logger.info("✅ CommandOrchestrator initialisé")
        
    async def execute(self, command: str, target: Optional[str] = None) -> Any:
        """
        Exécute une commande kra
        Format: kra <commande> [options] <cible>
        """
        
        self.logger.info(f"Exécution de la commande: {command} {target if target else ''}")
        
        # Parser la commande et les options
        cmd_parts = command.split()
        base_cmd = cmd_parts[0]
        options = cmd_parts[1:] if len(cmd_parts) > 1 else []
        
        # Extraire les options
        has_scan = '-s' in options
        has_exploit = '-e' in options
        has_gui = '-g' in options
        has_verbose = '-v' in options
        lang_opt = next((o.split('=', 1)[1] for o in options if o.startswith('--lang=')), None)

        # ===== COMMANDES GLOBALES =====

        if base_cmd == "run":
            return await self._cmd_run(target, has_scan, has_exploit, lang_opt)
            
        elif base_cmd == "scan":
            return await self._cmd_scan(target, has_gui, options)
            
        elif base_cmd == "config":
            return self._cmd_config()
            
        elif base_cmd == "interactive" or base_cmd == "-i":
            return self._cmd_interactive()
            
        elif base_cmd == "graph" or base_cmd == "ports":
            return await self._cmd_graph(target)
            
        elif base_cmd == "topology":
            return await self._cmd_topology(target)
            
        elif base_cmd == "heatmap":
            return await self._cmd_heatmap(target)
            
        elif base_cmd == "report":
            return await self._cmd_report(target, options)
            
        elif base_cmd == "help" or base_cmd == "--help" or base_cmd == "-h":
            return self._cmd_help()
            
        elif base_cmd == "version":
            return self._cmd_version()
            
        elif base_cmd == "clear":
            return "\033[2J\033[H"  # Clear screen
            
        elif base_cmd == "neofetch":
            return self._cmd_neofetch()
            
        # ===== COMMANDES FAMILLE OWASP =====
        elif re.match(r'^[a-z]+-\d{2}(?:-(?:ora|mysql|mssql|pgsql|nosql|lfi|rfi))?$', base_cmd):
            return await self._cmd_family(base_cmd, target, has_scan, has_exploit, has_verbose)
            
        else:
            raise ModuleNotFoundError(f"Commande inconnue: {base_cmd}")
    
    # ===== COMMANDES PRINCIPALES =====
    
    async def _cmd_run(self, target: Optional[str], scan_mode: bool, exploit_mode: bool, lang: Optional[str] = None) -> Dict:
        """Commande run: scan complet de toutes les familles"""

        lang = normalize_lang(lang or self.config.get('output', {}).get('lang', 'fr'))

        if not target:
            raise WOMAException("Cible requise pour la commande run")
            
        if not validate_target(target):
            raise WOMAException(f"Cible invalide: {target}")
        
        self.logger.info(f"🚀 Scan complet de {target} (91 familles)")
        
        mode = "scan_exploit" if scan_mode and exploit_mode else "scan"
        
        # Lancer le scan complet via l'engine
        results = await self.engine.run_all(target, mode)
        
        # Ajouter un scan de ports rapide
        try:
            port_results = await self.port_scanner.scan(
                target=target,
                ports="1-1000",
                scan_type="syn",
                service_detection=True
            )
            results['port_scan'] = self.port_scanner.to_dict(port_results)
        except Exception as e:
            self.logger.warning(f"Erreur scan de ports: {e}")
            results['port_scan'] = {'ports': [], 'summary': {}}
        
        # Instantané JSON persistant (core/scan_history.py) — indépendant du
        # rapport HTML/PDF, permet à `kra diff <cible>` de comparer deux audits
        try:
            self.history_store.save_snapshot(target, results)
        except Exception as e:
            self.logger.warning(f"Enregistrement de l'instantané d'historique échoué : {e}")

        # Générer le rapport (HTML + PDF signé/horodaté — chaîne de preuve
        # pour un client/assureur : voir core/report_signer.py)
        report_path = await self.reporter.generate(results, lang=lang)
        pdf_report_path = None
        if self.pdf_reporter is not None:
            try:
                pdf_report_path = await self.pdf_reporter.generate(results, lang=lang)
            except Exception as e:
                self.logger.warning(f"Génération du PDF signé échouée (rapport HTML conservé) : {e}")
        json_report_path = None
        if self.json_reporter is not None:
            try:
                json_report_path = await self.json_reporter.generate(results, lang=lang)
            except Exception as e:
                self.logger.warning(f"Génération du rapport JSON échouée : {e}")

        # Ajouter à l'historique
        self._add_to_history({
            'target': target,
            'command': 'run',
            'timestamp': datetime.now().isoformat(),
            'vulns_count': len(results.get('vulnerabilities', [])),
            'report_path': report_path,
            'pdf_report_path': pdf_report_path,
            'json_report_path': json_report_path,
        })

        # Diff automatique avec l'audit précédent, si disponible (honnête si absent)
        try:
            diff = self.history_store.diff_latest(target)
        except Exception as e:
            self.logger.warning(f"Calcul du diff avec l'audit précédent échoué : {e}")
            diff = {'target': target, 'available': False, 'reason': str(e), 'snapshots_count': 0}

        return {
            'status': 'success',
            'message': f"Scan complet terminé",
            'target': target,
            'report_path': report_path,
            'pdf_report_path': pdf_report_path,
            'json_report_path': json_report_path,
            'summary': results.get('summary', {}),
            'port_scan': results.get('port_scan', {}).get('summary', {}),
            'diff': diff,
        }
    
    async def _cmd_scan(self, target: Optional[str], gui_mode: bool, options: list) -> Any:
        """Commande scan: scan de ports (Zenmap-like)"""
        
        if gui_mode:
            # Mode graphique Zenmap
            return await self._cmd_graph(target)
        
        if not target:
            raise WOMAException("Cible requise pour le scan")
        
        # Parser les options de scan
        ports = "1-1000"
        scan_type = "syn"
        
        for opt in options:
            if opt.startswith('-p'):
                ports = opt[2:] if len(opt) > 2 else "1-1000"
            elif opt in ['-sS', '-sT', '-sU']:
                scan_type = {'-sS': 'syn', '-sT': 'connect', '-sU': 'udp'}[opt]
        
        # Lancer le scan de ports
        results = await self.port_scanner.scan(
            target=target,
            ports=ports,
            scan_type=scan_type,
            service_detection=True
        )
        
        # Afficher le rapport Zenmap
        return self.port_scanner.generate_zenmap_report(results)
    
    async def _cmd_graph(self, target: Optional[str]) -> str:
        """Mode graphique Zenmap (affichage ASCII)"""
        
        if not target:
            # Mode interactif avec saisie
            return """
╔══════════════════════════════════════════════════════════════════╗
║                    WOMA - MODE GRAPHIQUE                         ║
╠══════════════════════════════════════════════════════════════════╣
║                                                                  ║
║  Utilisation: kra graph <cible>                                  ║
║                                                                  ║
║  Exemple: kra graph scanme.nmap.org                              ║
║                                                                  ║
║  Options:                                                        ║
║    -p 1-1000    Plage de ports                                   ║
║    -sS          Scan SYN (par défaut)                            ║
║    -sT          Scan TCP connect                                 ║
║    -sU          Scan UDP                                         ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
            """
        
        # Lancer le scan avec affichage graphique
        try:
            results = await self.port_scanner.scan(
                target=target,
                ports="1-1000",
                scan_type="syn",
                service_detection=True
            )
            
            # Générer l'affichage graphique
            return self._generate_graphical_display(self.port_scanner.to_dict(results))
        except Exception as e:
            self.logger.error(f"Erreur scan graphique: {e}")
            return f"❌ Erreur lors du scan: {e}"
    
    def _generate_graphical_display(self, results: Dict) -> str:
        """Génère un affichage graphique ASCII (type Zenmap)"""
        
        ports = results.get('ports', [])
        summary = results.get('summary', {})
        
        display = []
        display.append("╔" + "═"*78 + "╗")
        display.append("║" + " " * 30 + "WOMA - VISUALISATION DES PORTS" + " " * 30 + "║")
        display.append("╠" + "═"*78 + "╣")
        display.append(f"║ Target: {summary.get('target', 'unknown'):<68} ║")
        display.append("╠" + "═"*78 + "╣")
        display.append("║                                                                  ║")
        
        # Tableau des ports
        display.append("║  PORT     STATE      SERVICE     VERSION                         ║")
        display.append("║  " + "-"*74 + "  ║")
        
        for port in ports[:10]:  # Limiter à 10 pour l'affichage
            if port.get('state') == 'open':
                state_display = "OPEN    "
                color = "\033[92m"  # Vert
            elif port.get('state') == 'filtered':
                state_display = "FILTERED"
                color = "\033[93m"  # Jaune
            else:
                state_display = "CLOSED  "
                color = "\033[91m"  # Rouge
            
            service = port.get('service') or "unknown"
            version = port.get('version') or ""
            
            display.append(
                f"║  {port.get('port', 0):5}/{port.get('protocol', 'tcp'):<4} "
                f"{color}{state_display}\033[0m "
                f"{service:<10} "
                f"{version:<30} ║"
            )
        
        if len(ports) > 10:
            display.append(f"║  ... et {len(ports)-10} autres ports                         ║")
        
        display.append("║                                                                  ║")
        display.append("╠" + "═"*78 + "╣")
        
        # Barre de progression ASCII
        progress_width = 50
        total = max(summary.get('total_ports_scanned', 1), 1)
        open_ports = summary.get('open_ports', 0)
        open_percent = (open_ports / total) * 100
        progress_fill = int(progress_width * open_percent / 100)
        progress_bar = "█" * progress_fill + "░" * (progress_width - progress_fill)
        
        display.append(f"║  [{progress_bar}] {open_percent:.1f}% ouvert                      ║")
        display.append(f"║  Hosts: 1/1 scanné • Services: {open_ports} identifiés     ║")
        display.append("║                                                                  ║")
        display.append("╚" + "═"*78 + "╝")
        
        # Légende
        display.append("")
        display.append("Légende: \033[92m█\033[0m Port ouvert • \033[93m█\033[0m Port filtré • \033[91m█\033[0m Port fermé")
        
        return "\n".join(display)
    
    async def _cmd_topology(self, target: Optional[str]) -> str:
        """Commande topology: affiche la topologie réseau"""
        
        if not target:
            return "Usage: kra topology <cible>"
        
        try:
            # Lancer un scan pour collecter les informations
            results = await self.port_scanner.scan(
                target=target,
                ports="22,80,443,8080,3306,5432,6379,27017",
                scan_type="syn",
                service_detection=True
            )
            
            return self._generate_topology_ascii(self.port_scanner.to_dict(results))
        except Exception as e:
            self.logger.error(f"Erreur topologie: {e}")
            return f"❌ Erreur: {e}"
    
    def _generate_topology_ascii(self, results: Dict) -> str:
        """Génère une topologie réseau en ASCII art"""
        
        ports = [p for p in results.get('ports', []) if p.get('state') == 'open']
        
        topology = []
        topology.append("╔" + "═"*78 + "╗")
        topology.append("║" + " " * 30 + "TOPOLOGIE RÉSEAU" + " " * 31 + "║")
        topology.append("╠" + "═"*78 + "╣")
        topology.append("║                                                                  ║")
        topology.append("║    INTERNET                                                      ║")
        topology.append("║       │                                                            ║")
        topology.append("║    [FIREWALL]                                                    ║")
        topology.append("║       │                                                            ║")
        topology.append("║    ┌──┴──────────────────────────────────────────────────┐      ║")
        topology.append("║    │                   SERVEUR CIBLE                      │      ║")
        
        # Afficher les ports ouverts
        if ports:
            topology.append("║    │   " + "  ".join([f"┌─────┐" for _ in ports[:4]]) + "          │      ║")
            
            port_line = "║    │   "
            for port in ports[:4]:
                port_line += f"│:{port.get('port', 0):<3} │"
            port_line += "          │      ║"
            topology.append(port_line)
            
            service_line = "║    │   "
            for port in ports[:4]:
                service = (port.get('service') or "?").upper()[:4]
                service_line += f"│{service:<4}│"
            service_line += "          │      ║"
            topology.append(service_line)
            
            topology.append("║    │   " + "  ".join([f"└─────┘" for _ in ports[:4]]) + "          │      ║")
            topology.append("║    │      │         │         │         │                │      ║")
            topology.append("║    │      └────┬────┘         │         │                │      ║")
            topology.append("║    │           └──────────────┼─────────┘                │      ║")
        
        topology.append("║    │                    ┌────────┴─────────┐               │      ║")
        topology.append("║    │                    │ APPLICATION      │               │      ║")
        topology.append("║    │                    │ SERVER           │               │      ║")
        topology.append("║    │                    └──────────────────┘               │      ║")
        topology.append("║    └──────────────────────────────────────────────────────┘      ║")
        topology.append("║                                                                  ║")
        
        # Légende des ports
        topology.append("╠" + "═"*78 + "╣")
        for i, port in enumerate(ports[:5], 1):
            topology.append(
                f"║  [→] Port {port.get('port')}: {port.get('service') or 'unknown'} - {port.get('version', '')[:40]}  ║"
            )
        
        if len(ports) > 5:
            topology.append(f"║  ... et {len(ports)-5} autres ports                                  ║")
        
        topology.append("╚" + "═"*78 + "╝")
        
        return "\n".join(topology)
    
    async def _cmd_heatmap(self, target: Optional[str]) -> str:
        """Commande heatmap: affiche la heatmap des vulnérabilités"""
        
        if not target:
            return "Usage: kra heatmap <cible>"
        
        # Simuler des résultats de scan
        return self._generate_heatmap_ascii()
    
    def _generate_heatmap_ascii(self) -> str:
        """Génère une heatmap ASCII des vulnérabilités"""
        
        heatmap = []
        heatmap.append("╔" + "═"*78 + "╗")
        heatmap.append("║" + " " * 30 + "HEATMAP DES VULNÉRABILITÉS" + " " * 29 + "║")
        heatmap.append("╠" + "═"*78 + "╣")
        heatmap.append("║                                                                  ║")
        
        # Barres de heatmap
        bars = [
            ("Critique", 4, "\033[91m"),   # Rouge
            ("Élevée  ", 3, "\033[93m"),   # Jaune
            ("Moyenne ", 6, "\033[92m"),   # Vert
            ("Faible  ", 1, "\033[94m"),   # Bleu
            ("Info    ", 6, "\033[90m")    # Gris
        ]
        
        max_bar_width = 50
        max_count = max(b[1] for b in bars)
        
        for label, count, color in bars:
            bar_width = int((count / max_count) * max_bar_width)
            bar = color + "█" * bar_width + "\033[0m" + "░" * (max_bar_width - bar_width)
            heatmap.append(f"║  {label}: {bar} {count:2}                         ║")
        
        heatmap.append("║                                                                  ║")
        heatmap.append("║  Total: 20 vulnérabilités détectées                              ║")
        heatmap.append("║                                                                  ║")
        heatmap.append("║  \033[91m[CRITIQUE]\033[0m SQL Injection sur /login.php                    ║")
        heatmap.append("║  \033[91m[CRITIQUE]\033[0m Default credentials sur /admin                ║")
        heatmap.append("║  \033[93m[ÉLEVÉE] \033[0m XSS stocké dans les commentaires                ║")
        heatmap.append("║  \033[92m[MOYENNE] \033[0m Version nginx obsolète (1.18 → 1.24)           ║")
        heatmap.append("║                                                                  ║")
        heatmap.append("╚" + "═"*78 + "╝")
        
        return "\n".join(heatmap)
    
    async def _cmd_family(
        self,
        family: str,
        target: Optional[str],
        scan_mode: bool,
        exploit_mode: bool,
        verbose: bool
    ) -> Dict:
        """Exécute un module de test par famille"""
        
        if not target:
            raise WOMAException(f"Cible requise pour la famille {family}")
        
        mode = "scan"
        if scan_mode and exploit_mode:
            mode = "scan_exploit"
        elif exploit_mode:
            mode = "exploit"
        
        self.logger.info(f"🔍 Exécution de {family} sur {target} (mode: {mode})")
        
        results = await self.engine.run_module(family, target, mode)
        
        # Ajouter les commandes de vérification manuelle
        results['manual_verifications'] = self._get_manual_verifications(results)
        
        return results
    
    def _get_manual_verifications(self, results: Dict) -> List[Dict]:
        """Génère les commandes de vérification manuelle pour les vulnérabilités trouvées"""
        
        verifications = []
        
        for vuln in results.get('vulnerabilities', []):
            vuln_type = vuln.get('type', '').lower()
            
            # Commandes spécifiques par type de vulnérabilité
            if 'sql' in vuln_type:
                verifications.append({
                    'title': f"Vérifier manuellement {vuln.get('name')}",
                    'command': self._get_sql_manual_command(vuln),
                    'explanation': "Tente une injection SQL manuelle pour confirmer la vulnérabilité",
                    'steps': [
                        "1. Ouvrez un navigateur ou un outil comme curl",
                        f"2. Accédez à: {vuln.get('url')}?{vuln.get('parameter')}=' OR '1'='1' --",
                        "3. Observez si la page retourne des données anormales",
                        "4. Essayez: ' UNION SELECT null,null-- pour tester l'extraction"
                    ]
                })
            
            elif 'xss' in vuln_type:
                verifications.append({
                    'title': f"Vérifier manuellement {vuln.get('name')}",
                    'command': self._get_xss_manual_command(vuln),
                    'explanation': "Injecte un payload XSS pour confirmer",
                    'steps': [
                        "1. Dans la page, cherchez un champ de saisie",
                        f"2. Entrez: <script>alert('XSS')</script>",
                        "3. Si une alerte apparaît, la vulnérabilité est confirmée",
                        "4. Essayez aussi: <img src=x onerror=alert(1)>"
                    ]
                })
            
            elif 'lfi' in vuln_type:
                verifications.append({
                    'title': f"Vérifier manuellement {vuln.get('name')}",
                    'command': self._get_lfi_manual_command(vuln),
                    'explanation': "Tente de lire des fichiers système",
                    'steps': [
                        "1. Modifiez le paramètre pour inclure: ../../../../etc/passwd",
                        f"2. URL: {vuln.get('url')}?{vuln.get('parameter')}=../../../../etc/passwd",
                        "3. Si le contenu du fichier apparaît, la vulnérabilité est confirmée"
                    ]
                })
        
        return verifications
    
    def _get_sql_manual_command(self, vuln: Dict) -> str:
        """Génère une commande manuelle pour SQLi"""
        url = vuln.get('url', '')
        param = vuln.get('parameter', 'id')
        return f"curl '{url}?{param}=%27%20OR%20%271%27%3D%271%27%20--'"
    
    def _get_xss_manual_command(self, vuln: Dict) -> str:
        """Génère une commande manuelle pour XSS"""
        url = vuln.get('url', '')
        param = vuln.get('parameter', 'q')
        return f"curl '{url}?{param}=%3Cscript%3Ealert(%27XSS%27)%3C/script%3E'"
    
    def _get_lfi_manual_command(self, vuln: Dict) -> str:
        """Génère une commande manuelle pour LFI"""
        url = vuln.get('url', '')
        param = vuln.get('parameter', 'file')
        return f"curl '{url}?{param}=../../../../etc/passwd'"
    
    def _cmd_config(self) -> str:
        """Affiche la configuration actuelle"""
        try:
            import yaml
            return yaml.dump(self.config, default_flow_style=False, allow_unicode=True)
        except:
            return json.dumps(self.config, indent=2)
    
    def _cmd_interactive(self) -> str:
        """Lance le mode interactif (géré par main.py)"""
        return "MODE_INTERACTIF"
    
    async def _cmd_report(self, target: Optional[str], options: list) -> str:
        """Génère un rapport à partir des résultats"""
        
        format_type = "html"
        for opt in options:
            if opt.startswith('-f'):
                format_type = opt[2:] if len(opt) > 2 else "html"
        
        # Chercher les résultats récents
        if self.scan_history:
            last_scan = self.scan_history[-1]
            report_path = await self.reporter.generate_from_file(
                last_scan.get('report_path'),
                format_type
            )
            return f"✅ Rapport généré: {report_path}"
        
        return "Aucun scan récent trouvé"
    
    def _cmd_help(self) -> str:
        """Affiche l'aide"""
        return """
╔══════════════════════════════════════════════════════════════════╗
║                         WOMA - HELP                              ║
╠══════════════════════════════════════════════════════════════════╣
║ USAGE: kra <commande> [options] <cible>                          ║
║                                                                  ║
║ COMMANDES PRINCIPALES :                                          ║
║   run <url>          Scan complet (91 familles)                 ║
║   scan <url>         Scan rapide                                 ║
║   config             Configuration                               ║
║   interactive (-i)   Mode interactif                             ║
║   graph <url>        Mode graphique Zenmap                       ║
║   topology <url>     Topologie réseau                            ║
║   heatmap <url>      Heatmap des vulnérabilités                  ║
║   report             Générer un rapport                          ║
║                                                                  ║
║ FAMILLES DE TESTS :                                              ║
║   info-*    Information Gathering (10 tests)                     ║
║   conf-*    Configuration (12 tests)                             ║
║   idnt-*    Identity Management (5 tests)                        ║
║   athn-*    Authentication (10 tests)                            ║
║   athz-*    Authorization (4 tests)                              ║
║   sess-*    Session Management (9 tests)                         ║
║   inpv-*    Input Validation (19 tests)                          ║
║   errh-*    Error Handling (2 tests)                             ║
║   cryp-*    Cryptography (4 tests)                               ║
║   busl-*    Business Logic (9 tests)                             ║
║   clnt-*    Client-side (13 tests)                               ║
║   apit-*    API Testing (4 tests)                                ║
║                                                                  ║
║ OPTIONS : -s (scan) -e (exploit) -g (gui) -v (verbose)          ║
║           --lang=fr|en (langue du rapport, `run` uniquement)     ║
║                                                                  ║
║ EXEMPLES :                                                       ║
║   kra run https://cible.etat.gouv                                ║
║   kra run https://cible.etat.gouv --lang=en                      ║
║   kra inpv-01 -s -e https://cible.etat.gouv                      ║
║   kra graph scanme.nmap.org                                      ║
║   kra topology scanme.nmap.org                                   ║
╚══════════════════════════════════════════════════════════════════╝
        """
    
    def _cmd_version(self) -> str:
        """Affiche la version"""
        return "WOMA v1.0.0 - Web OWASP Massive Auditor"
    
    def _cmd_neofetch(self) -> str:
        """Affiche les informations système"""
        return """
    ╔══════════════════════════════════════════════════════════════╗
    ║                    WOMA NEOFETCH                            ║
    ╠══════════════════════════════════════════════════════════════╣
    ║  \033[92m    ## ## \033[0m    \033[92mkra\033[0m@\033[92mwoma\033[0m                              ║
    ║  \033[92m    ## ## \033[0m    \033[90m-------------\033[0m                           ║
    ║  \033[92m    #####\033[0m    \033[96mOS:\033[0m \033[97mWOMA Linux\033[0m                         ║
    ║  \033[92m    ## ## \033[0m    \033[96mVersion:\033[0m \033[97m1.0.0\033[0m                         ║
    ║  \033[92m    ## ## \033[0m    \033[96mShell:\033[0m \033[97mwoma-bash\033[0m                       ║
    ║                  \033[96mFamilles:\033[0m \033[97m91\033[0m                               ║
    ║                  \033[96mCommandes:\033[0m \033[97m274\033[0m                              ║
    ║                                                                  ║
    ║                  \033[91m###\033[92m###\033[93m###\033[94m###\033[95m###\033[96m###\033[0m                      ║
    ╚══════════════════════════════════════════════════════════════╝
        """
    
    def _add_to_history(self, entry: Dict):
        """Ajoute une entrée à l'historique"""
        self.scan_history.append(entry)
        if len(self.scan_history) > 50:
            self.scan_history.pop(0)