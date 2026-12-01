# utils/date_utils.py
"""
WOMA Date Utilities - Date and time handling
Version: Production 1.0
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Optional, Union
import calendar
import re

class DateUtils:
    """
    Utilitaires de gestion des dates
    """
    
    @staticmethod
    def now() -> datetime:
        """Retourne la date/heure actuelle"""
        return datetime.now()
    
    @staticmethod
    def utcnow() -> datetime:
        """Retourne la date/heure UTC actuelle"""
        return datetime.now(timezone.utc)
    
    @staticmethod
    def timestamp() -> int:
        """Retourne le timestamp actuel"""
        return int(time.time())
    
    @staticmethod
    def from_timestamp(timestamp: int) -> datetime:
        """Convertit un timestamp en datetime"""
        return datetime.fromtimestamp(timestamp)
    
    @staticmethod
    def to_timestamp(dt: datetime) -> int:
        """Convertit un datetime en timestamp"""
        return int(dt.timestamp())
    
    @staticmethod
    def format_date(dt: datetime, format: str = '%Y-%m-%d') -> str:
        """Formate une date"""
        return dt.strftime(format)
    
    @staticmethod
    def format_datetime(dt: datetime, format: str = '%Y-%m-%d %H:%M:%S') -> str:
        """Formate une date/heure"""
        return dt.strftime(format)
    
    @staticmethod
    def parse_date(date_str: str, format: str = '%Y-%m-%d') -> Optional[datetime]:
        """Parse une chaîne de date"""
        try:
            return datetime.strptime(date_str, format)
        except:
            return None
    
    @staticmethod
    def parse_http_date(date_str: str) -> Optional[datetime]:
        """
        Parse une date au format HTTP
        Ex: Wed, 17 Mar 2026 10:15:30 GMT
        """
        try:
            # Formats HTTP courants
            formats = [
                '%a, %d %b %Y %H:%M:%S %Z',
                '%A, %d-%b-%y %H:%M:%S %Z',
                '%a %b %d %H:%M:%S %Y'
            ]
            
            for fmt in formats:
                try:
                    return datetime.strptime(date_str, fmt)
                except:
                    continue
            return None
        except:
            return None
    
    @staticmethod
    def parse_iso_date(date_str: str) -> Optional[datetime]:
        """Parse une date ISO 8601"""
        try:
            return datetime.fromisoformat(date_str.replace('Z', '+00:00'))
        except:
            return None
    
    @staticmethod
    def time_ago(timestamp: int, detailed: bool = False) -> str:
        """
        Retourne le temps écoulé depuis un timestamp
        """
        diff = DateUtils.timestamp() - timestamp
        
        if diff < 60:
            return f"{int(diff)} second{'s' if diff > 1 else ''} ago"
        elif diff < 3600:
            minutes = int(diff / 60)
            return f"{minutes} minute{'s' if minutes > 1 else ''} ago"
        elif diff < 86400:
            hours = int(diff / 3600)
            return f"{hours} hour{'s' if hours > 1 else ''} ago"
        elif diff < 2592000:
            days = int(diff / 86400)
            return f"{days} day{'s' if days > 1 else ''} ago"
        elif diff < 31536000:
            months = int(diff / 2592000)
            return f"{months} month{'s' if months > 1 else ''} ago"
        else:
            years = int(diff / 31536000)
            return f"{years} year{'s' if years > 1 else ''} ago"
    
    @staticmethod
    def time_until(timestamp: int) -> str:
        """
        Retourne le temps restant jusqu'à un timestamp
        """
        diff = timestamp - DateUtils.timestamp()
        
        if diff < 0:
            return "already passed"
        
        if diff < 60:
            return f"in {int(diff)} second{'s' if diff > 1 else ''}"
        elif diff < 3600:
            minutes = int(diff / 60)
            return f"in {minutes} minute{'s' if minutes > 1 else ''}"
        elif diff < 86400:
            hours = int(diff / 3600)
            return f"in {hours} hour{'s' if hours > 1 else ''}"
        elif diff < 2592000:
            days = int(diff / 86400)
            return f"in {days} day{'s' if days > 1 else ''}"
        elif diff < 31536000:
            months = int(diff / 2592000)
            return f"in {months} month{'s' if months > 1 else ''}"
        else:
            years = int(diff / 31536000)
            return f"in {years} year{'s' if years > 1 else ''}"
    
    @staticmethod
    def is_expired(timestamp: int) -> bool:
        """Vérifie si un timestamp est expiré"""
        return timestamp < DateUtils.timestamp()
    
    @staticmethod
    def add_days(dt: datetime, days: int) -> datetime:
        """Ajoute des jours à une date"""
        return dt + timedelta(days=days)
    
    @staticmethod
    def add_hours(dt: datetime, hours: int) -> datetime:
        """Ajoute des heures à une date"""
        return dt + timedelta(hours=hours)
    
    @staticmethod
    def add_minutes(dt: datetime, minutes: int) -> datetime:
        """Ajoute des minutes à une date"""
        return dt + timedelta(minutes=minutes)
    
    @staticmethod
    def add_seconds(dt: datetime, seconds: int) -> datetime:
        """Ajoute des secondes à une date"""
        return dt + timedelta(seconds=seconds)
    
    @staticmethod
    def days_between(start: datetime, end: datetime) -> int:
        """Retourne le nombre de jours entre deux dates"""
        return abs((end - start).days)
    
    @staticmethod
    def hours_between(start: datetime, end: datetime) -> float:
        """Retourne le nombre d'heures entre deux dates"""
        return abs((end - start).total_seconds() / 3600)
    
    @staticmethod
    def minutes_between(start: datetime, end: datetime) -> float:
        """Retourne le nombre de minutes entre deux dates"""
        return abs((end - start).total_seconds() / 60)
    
    @staticmethod
    def seconds_between(start: datetime, end: datetime) -> float:
        """Retourne le nombre de secondes entre deux dates"""
        return abs((end - start).total_seconds())
    
    @staticmethod
    def get_weekday(dt: datetime) -> str:
        """Retourne le jour de la semaine"""
        weekdays = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
        return weekdays[dt.weekday()]
    
    @staticmethod
    def get_month(dt: datetime) -> str:
        """Retourne le mois"""
        months = ['January', 'February', 'March', 'April', 'May', 'June',
                 'July', 'August', 'September', 'October', 'November', 'December']
        return months[dt.month - 1]
    
    @staticmethod
    def is_weekend(dt: datetime) -> bool:
        """Vérifie si c'est un weekend"""
        return dt.weekday() >= 5
    
    @staticmethod
    def get_first_day_of_month(dt: datetime) -> datetime:
        """Retourne le premier jour du mois"""
        return dt.replace(day=1)
    
    @staticmethod
    def get_last_day_of_month(dt: datetime) -> datetime:
        """Retourne le dernier jour du mois"""
        last_day = calendar.monthrange(dt.year, dt.month)[1]
        return dt.replace(day=last_day)
    
    @staticmethod
    def get_age(birthdate: datetime) -> int:
        """Calcule l'âge à partir d'une date de naissance"""
        today = datetime.now()
        age = today.year - birthdate.year
        if (today.month, today.day) < (birthdate.month, birthdate.day):
            age -= 1
        return age