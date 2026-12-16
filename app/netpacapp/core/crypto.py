"""Encryption of stored secrets with the Fernet key ENCRYPTION_KEY from secret.env."""

from cryptography.fernet import Fernet

from netpacapp.core.config import secret_config
from netpacapp.core.logs import logger


def ensure_encryption_key():
    """Returns the ENCRYPTION_KEY from secret.env if it is a valid Fernet key, else None."""

    existing_key = secret_config.get("ENCRYPTION_KEY")
    if not existing_key:
        logger.error("ENCRYPTION_KEY not found in secret.env")
        logger.error("The Secrets feature will be disabled.")
        logger.error("To use Secrets, generate a key and add to secret.env.")
        return None
    
    try:
        Fernet(existing_key.encode())
        return existing_key
    except Exception as e:
        logger.error(f"ENCRYPTION_KEY has an invalid format: {e}")
        logger.error("The Secrets feature will be disabled.")
        logger.error("To use Secrets, generate a key and add to secret.env.")
        return None


encryption_key = ensure_encryption_key()


class SecretEncryption:
    """Encrypts and decrypts stored secrets with the Fernet key."""

    def __init__(self, key):
        """Initialises the cipher; encryption is disabled if the key is missing or invalid."""

        if key is None:
            self.cipher = None
            logger.warning("Encryption NOT initialized - Secrets feature disabled")
            return
            
        try:
            self.cipher = Fernet(key.encode())
        except Exception as e:
            self.cipher = None
            logger.error(f"Error initializing encryption: {e}")
    
    def is_available(self):
        """Returns True if encryption can be used."""

        return self.cipher is not None
    
    def encrypt(self, password: str) -> str:
        """Encrypts a plain text value."""

        if not self.is_available():
            raise ValueError("Encryption not available - ENCRYPTION_KEY is missing or invalid")
        try:
            return self.cipher.encrypt(password.encode()).decode()
        except Exception as e:
            logger.error(f"Encryption error: {e}")
            raise
    
    def decrypt(self, encrypted_password: str) -> str:
        """Decrypts a value encrypted with encrypt()."""

        if not self.is_available():
            raise ValueError("Decryption not available - ENCRYPTION_KEY is missing or invalid")
        try:
            return self.cipher.decrypt(encrypted_password.encode()).decode()
        except Exception as e:
            logger.error(f"Decryption error: {e}")
            raise


encryption = SecretEncryption(encryption_key)
