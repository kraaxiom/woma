# utils/file_utils.py
"""
WOMA File Utilities - File handling and manipulation
Version: Production 1.0
"""

import os
import shutil
import tempfile
import hashlib
import json
import yaml
import csv
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
import mimetypes

from utils.logger import get_logger

logger = get_logger()

class FileUtils:
    """
    Utilitaires de manipulation de fichiers
    """
    
    @staticmethod
    def ensure_dir(path: Union[str, Path]) -> Path:
        """Crée un répertoire s'il n'existe pas"""
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)
        return path
    
    @staticmethod
    def safe_path(base_dir: Union[str, Path], user_path: str) -> Optional[Path]:
        """
        Vérifie qu'un chemin est sûr (pas de traversée)
        """
        base = Path(base_dir).resolve()
        full = (base / user_path).resolve()
        
        try:
            full.relative_to(base)
            return full
        except ValueError:
            return None
    
    @staticmethod
    def read_file(path: Union[str, Path], encoding: str = 'utf-8') -> Optional[str]:
        """Lit un fichier texte"""
        try:
            with open(path, 'r', encoding=encoding) as f:
                return f.read()
        except Exception as e:
            logger.error(f"Failed to read file {path}: {e}")
            return None
    
    @staticmethod
    def write_file(path: Union[str, Path], content: str, encoding: str = 'utf-8') -> bool:
        """Écrit dans un fichier texte"""
        try:
            FileUtils.ensure_dir(Path(path).parent)
            with open(path, 'w', encoding=encoding) as f:
                f.write(content)
            return True
        except Exception as e:
            logger.error(f"Failed to write file {path}: {e}")
            return False
    
    @staticmethod
    def append_file(path: Union[str, Path], content: str, encoding: str = 'utf-8') -> bool:
        """Ajoute à un fichier texte"""
        try:
            FileUtils.ensure_dir(Path(path).parent)
            with open(path, 'a', encoding=encoding) as f:
                f.write(content)
            return True
        except Exception as e:
            logger.error(f"Failed to append to file {path}: {e}")
            return False
    
    @staticmethod
    def read_json(path: Union[str, Path]) -> Optional[Any]:
        """Lit un fichier JSON"""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Failed to read JSON from {path}: {e}")
            return None
    
    @staticmethod
    def write_json(path: Union[str, Path], data: Any, pretty: bool = True) -> bool:
        """Écrit un fichier JSON"""
        try:
            FileUtils.ensure_dir(Path(path).parent)
            with open(path, 'w', encoding='utf-8') as f:
                if pretty:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                else:
                    json.dump(data, f, ensure_ascii=False)
            return True
        except Exception as e:
            logger.error(f"Failed to write JSON to {path}: {e}")
            return False
    
    @staticmethod
    def read_yaml(path: Union[str, Path]) -> Optional[Any]:
        """Lit un fichier YAML"""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return yaml.safe_load(f)
        except Exception as e:
            logger.error(f"Failed to read YAML from {path}: {e}")
            return None
    
    @staticmethod
    def write_yaml(path: Union[str, Path], data: Any) -> bool:
        """Écrit un fichier YAML"""
        try:
            FileUtils.ensure_dir(Path(path).parent)
            with open(path, 'w', encoding='utf-8') as f:
                yaml.dump(data, f, default_flow_style=False, allow_unicode=True)
            return True
        except Exception as e:
            logger.error(f"Failed to write YAML to {path}: {e}")
            return False
    
    @staticmethod
    def read_csv(path: Union[str, Path], delimiter: str = ',') -> Optional[List[Dict]]:
        """Lit un fichier CSV"""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f, delimiter=delimiter)
                return list(reader)
        except Exception as e:
            logger.error(f"Failed to read CSV from {path}: {e}")
            return None
    
    @staticmethod
    def write_csv(path: Union[str, Path], data: List[Dict], fieldnames: List[str] = None) -> bool:
        """Écrit un fichier CSV"""
        try:
            FileUtils.ensure_dir(Path(path).parent)
            with open(path, 'w', encoding='utf-8', newline='') as f:
                if not fieldnames and data:
                    fieldnames = data[0].keys()
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(data)
            return True
        except Exception as e:
            logger.error(f"Failed to write CSV to {path}: {e}")
            return False
    
    @staticmethod
    def file_hash(path: Union[str, Path], algorithm: str = 'sha256') -> Optional[str]:
        """Calcule le hash d'un fichier"""
        try:
            hash_func = hashlib.new(algorithm)
            with open(path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_func.update(chunk)
            return hash_func.hexdigest()
        except Exception as e:
            logger.error(f"Failed to hash file {path}: {e}")
            return None
    
    @staticmethod
    def file_size(path: Union[str, Path]) -> Optional[int]:
        """Retourne la taille d'un fichier"""
        try:
            return Path(path).stat().st_size
        except Exception as e:
            logger.error(f"Failed to get size of {path}: {e}")
            return None
    
    @staticmethod
    def file_mime(path: Union[str, Path]) -> str:
        """Retourne le type MIME d'un fichier"""
        mime_type, _ = mimetypes.guess_type(str(path))
        return mime_type or 'application/octet-stream'
    
    @staticmethod
    def list_files(directory: Union[str, Path], pattern: str = '*') -> List[Path]:
        """Liste les fichiers dans un répertoire"""
        try:
            return list(Path(directory).glob(pattern))
        except Exception as e:
            logger.error(f"Failed to list files in {directory}: {e}")
            return []
    
    @staticmethod
    def copy_file(src: Union[str, Path], dst: Union[str, Path]) -> bool:
        """Copie un fichier"""
        try:
            FileUtils.ensure_dir(Path(dst).parent)
            shutil.copy2(src, dst)
            return True
        except Exception as e:
            logger.error(f"Failed to copy {src} to {dst}: {e}")
            return False
    
    @staticmethod
    def move_file(src: Union[str, Path], dst: Union[str, Path]) -> bool:
        """Déplace un fichier"""
        try:
            FileUtils.ensure_dir(Path(dst).parent)
            shutil.move(src, dst)
            return True
        except Exception as e:
            logger.error(f"Failed to move {src} to {dst}: {e}")
            return False
    
    @staticmethod
    def delete_file(path: Union[str, Path]) -> bool:
        """Supprime un fichier"""
        try:
            Path(path).unlink()
            return True
        except Exception as e:
            logger.error(f"Failed to delete {path}: {e}")
            return False
    
    @staticmethod
    def create_temp_file(content: str = None, suffix: str = None) -> str:
        """Crée un fichier temporaire"""
        try:
            fd, path = tempfile.mkstemp(suffix=suffix)
            if content:
                with os.fdopen(fd, 'w') as f:
                    f.write(content)
            else:
                os.close(fd)
            return path
        except Exception as e:
            logger.error(f"Failed to create temp file: {e}")
            return None
    
    @staticmethod
    def create_temp_dir() -> str:
        """Crée un répertoire temporaire"""
        try:
            return tempfile.mkdtemp()
        except Exception as e:
            logger.error(f"Failed to create temp dir: {e}")
            return None
    
    @staticmethod
    def split_file(path: Union[str, Path], lines_per_file: int) -> List[Path]:
        """Divise un fichier en plusieurs fichiers"""
        output_files = []
        try:
            with open(path, 'r', encoding='utf-8') as f:
                file_count = 1
                current_lines = []
                
                for line in f:
                    current_lines.append(line)
                    if len(current_lines) >= lines_per_file:
                        output_path = Path(f"{path}.part{file_count}")
                        with open(output_path, 'w', encoding='utf-8') as out:
                            out.writelines(current_lines)
                        output_files.append(output_path)
                        file_count += 1
                        current_lines = []
                
                if current_lines:
                    output_path = Path(f"{path}.part{file_count}")
                    with open(output_path, 'w', encoding='utf-8') as out:
                        out.writelines(current_lines)
                    output_files.append(output_path)
            
            return output_files
        except Exception as e:
            logger.error(f"Failed to split file {path}: {e}")
            return []
    
    @staticmethod
    def merge_files(file_list: List[Union[str, Path]], output_path: Union[str, Path]) -> bool:
        """Fusionne plusieurs fichiers"""
        try:
            with open(output_path, 'w', encoding='utf-8') as out:
                for file_path in file_list:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        out.write(f.read())
            return True
        except Exception as e:
            logger.error(f"Failed to merge files: {e}")
            return False