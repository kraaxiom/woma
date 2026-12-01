# utils/logger.py
"""
WOMA Logger - Logging management with rotation and levels
Version: Production 1.0 - Avec get_logger exportée
"""

import logging
import sys
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional
from datetime import datetime

# Configuration des couleurs
class ColoredFormatter(logging.Formatter):
    """Formatter avec couleurs pour la console"""
    
    COLORS = {
        'DEBUG': '\033[36m',      # Cyan
        'INFO': '\033[32m',       # Vert
        'WARNING': '\033[33m',    # Jaune
        'ERROR': '\033[31m',      # Rouge
        'CRITICAL': '\033[35m',   # Magenta
        'RESET': '\033[0m'
    }
    
    def format(self, record):
        levelname = record.levelname
        if levelname in self.COLORS:
            record.levelname = f"{self.COLORS[levelname]}{levelname}{self.COLORS['RESET']}"
        return super().format(record)

# Logger singleton
_logger = None

def setup_logger(
    name: str = "woma",
    log_dir: Optional[Path] = None,
    level: str = "INFO",
    verbose: bool = False,
    json_format: bool = False
) -> logging.Logger:
    """
    Configure le logger principal
    """
    global _logger
    
    if _logger is not None:
        return _logger
    
    # Créer le logger
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG if verbose else getattr(logging, level.upper()))
    
    # Éviter les doublons
    logger.handlers.clear()
    
    # Formatter pour console
    console_formatter = ColoredFormatter(
        '%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%H:%M:%S'
    )
    
    # Console handler avec encodage UTF-8 force (Windows cp1252 ne supporte pas les emojis)
    import io
    utf8_stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)
    console_handler = logging.StreamHandler(utf8_stdout)
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)
    
    # File handler si log_dir spécifié
    if log_dir:
        log_dir = Path(log_dir)
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            
            # Log général avec rotation
            general_handler = RotatingFileHandler(
                log_dir / "woma.log",
                maxBytes=10*1024*1024,  # 10 MB
                backupCount=5
            )
            
            if json_format:
                general_handler.setFormatter(logging.Formatter(
                    '{"time":"%(asctime)s","level":"%(levelname)s","module":"%(module)s","message":"%(message)s"}'
                ))
            else:
                general_handler.setFormatter(logging.Formatter(
                    '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
                ))
            logger.addHandler(general_handler)
            
            # Error log séparé
            error_handler = RotatingFileHandler(
                log_dir / "error.log",
                maxBytes=10*1024*1024,
                backupCount=5
            )
            error_handler.setLevel(logging.ERROR)
            error_handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s\n%(exc_info)s'
            ))
            logger.addHandler(error_handler)
            
            # Debug log si verbose
            if verbose:
                debug_handler = RotatingFileHandler(
                    log_dir / "debug.log",
                    maxBytes=10*1024*1024,
                    backupCount=3
                )
                debug_handler.setLevel(logging.DEBUG)
                debug_handler.setFormatter(logging.Formatter(
                    '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
                ))
                logger.addHandler(debug_handler)
                
        except Exception as e:
            print(f"⚠️ Erreur création des logs: {e}")
    
    _logger = logger
    return logger

def get_logger() -> logging.Logger:
    """
    Retourne le logger configuré
    Si le logger n'est pas configuré, le configure avec les valeurs par défaut
    """
    global _logger
    if _logger is None:
        # Configuration par défaut sans dossier de logs
        _logger = setup_logger(verbose=False)
    return _logger

class LoggerMixin:
    """Mixin pour ajouter un logger à une classe"""
    
    @property
    def logger(self) -> logging.Logger:
        if not hasattr(self, '_logger'):
            self._logger = get_logger().getChild(self.__class__.__name__)
        return self._logger

def log_exception(logger, e, message: str = None):
    """Log une exception avec trace"""
    if message:
        logger.error(f"{message}: {e}")
    else:
        logger.error(f"Exception: {e}")
    logger.debug("Exception details:", exc_info=True)

# Exporter les fonctions principales
__all__ = ['setup_logger', 'get_logger', 'LoggerMixin', 'log_exception']