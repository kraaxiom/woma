# utils/crypto_utils.py
"""
WOMA Crypto Utilities - Cryptographic functions
Version: Production 1.0
"""

import hashlib
import hmac
import base64
import random
import string
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

class CryptoUtils:
    """
    Utilitaires cryptographiques
    """
    
    @staticmethod
    def md5(text: str) -> str:
        """Hash MD5"""
        return hashlib.md5(text.encode()).hexdigest()
    
    @staticmethod
    def sha1(text: str) -> str:
        """Hash SHA1"""
        return hashlib.sha1(text.encode()).hexdigest()
    
    @staticmethod
    def sha256(text: str) -> str:
        """Hash SHA256"""
        return hashlib.sha256(text.encode()).hexdigest()
    
    @staticmethod
    def sha512(text: str) -> str:
        """Hash SHA512"""
        return hashlib.sha512(text.encode()).hexdigest()
    
    @staticmethod
    def hmac_sha256(key: str, message: str) -> str:
        """HMAC SHA256"""
        return hmac.new(
            key.encode(),
            message.encode(),
            hashlib.sha256
        ).hexdigest()
    
    @staticmethod
    def base64_encode(data: str) -> str:
        """Encode en base64"""
        return base64.b64encode(data.encode()).decode()
    
    @staticmethod
    def base64_decode(data: str) -> str:
        """Décode du base64"""
        try:
            return base64.b64decode(data).decode()
        except:
            return data
    
    @staticmethod
    def base64url_encode(data: str) -> str:
        """Encode en base64 URL-safe"""
        return base64.urlsafe_b64encode(data.encode()).decode().rstrip('=')
    
    @staticmethod
    def base64url_decode(data: str) -> str:
        """Décode du base64 URL-safe"""
        try:
            padding = '=' * (4 - (len(data) % 4))
            return base64.urlsafe_b64decode(data + padding).decode()
        except:
            return data
    
    @staticmethod
    def generate_random_bytes(length: int = 32) -> bytes:
        """Génère des bytes aléatoires"""
        return os.urandom(length)
    
    @staticmethod
    def generate_random_string(length: int = 32) -> str:
        """Génère une chaîne aléatoire"""
        return ''.join(random.choices(string.ascii_letters + string.digits, k=length))
    
    @staticmethod
    def generate_api_key(length: int = 32) -> str:
        """Génère une clé API"""
        return CryptoUtils.generate_random_string(length)
    
    @staticmethod
    def generate_jwt_secret(length: int = 64) -> str:
        """Génère un secret JWT"""
        return base64.b64encode(CryptoUtils.generate_random_bytes(length)).decode()
    
    @staticmethod
    def encrypt_aes(key: bytes, plaintext: bytes) -> bytes:
        """Chiffrement AES (CBC)"""
        iv = os.urandom(16)
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        
        # Padding PKCS7
        pad_length = 16 - (len(plaintext) % 16)
        plaintext += bytes([pad_length]) * pad_length
        
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return iv + ciphertext
    
    @staticmethod
    def decrypt_aes(key: bytes, ciphertext: bytes) -> bytes:
        """Déchiffrement AES (CBC)"""
        iv = ciphertext[:16]
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext[16:]) + decryptor.finalize()
        
        # Enlever le padding PKCS7
        pad_length = plaintext[-1]
        return plaintext[:-pad_length]
    
    @staticmethod
    def encrypt_fernet(key: bytes, data: bytes) -> bytes:
        """Chiffrement Fernet (AES-128)"""
        f = Fernet(base64.urlsafe_b64encode(key[:32]))
        return f.encrypt(data)
    
    @staticmethod
    def decrypt_fernet(key: bytes, token: bytes) -> bytes:
        """Déchiffrement Fernet"""
        f = Fernet(base64.urlsafe_b64encode(key[:32]))
        return f.decrypt(token)
    
    @staticmethod
    def derive_key(password: str, salt: bytes = None, length: int = 32) -> tuple:
        """
        Dérive une clé à partir d'un mot de passe (PBKDF2)
        """
        if salt is None:
            salt = os.urandom(16)
        
        kdf = PBKDF2(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=100000,
            backend=default_backend()
        )
        key = kdf.derive(password.encode())
        return key, salt
    
    @staticmethod
    def hash_password(password: str) -> str:
        """
        Hash un mot de passe (bcrypt-like)
        """
        salt = os.urandom(16)
        key, _ = CryptoUtils.derive_key(password, salt, 32)
        return base64.b64encode(salt + key).decode()
    
    @staticmethod
    def verify_password(password: str, hash_str: str) -> bool:
        """
        Vérifie un mot de passe hashé
        """
        try:
            data = base64.b64decode(hash_str)
            salt = data[:16]
            original_key = data[16:]
            key, _ = CryptoUtils.derive_key(password, salt, 32)
            return hmac.compare_digest(key, original_key)
        except:
            return False
    
    @staticmethod
    def parse_jwt(token: str) -> dict:
        """
        Parse un JWT sans vérification
        """
        parts = token.split('.')
        if len(parts) != 3:
            return {}
        
        try:
            header = CryptoUtils.base64url_decode(parts[0])
            payload = CryptoUtils.base64url_decode(parts[1])
            return {
                'header': json.loads(header),
                'payload': json.loads(payload)
            }
        except:
            return {}
    
    @staticmethod
    def generate_uuid() -> str:
        """Génère un UUID v4"""
        import uuid
        return str(uuid.uuid4())