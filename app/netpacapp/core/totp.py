"""TOTP secrets (stored encrypted) and one-time use of codes."""

import hmac
import re
import time

import pyotp

from netpacapp.core.crypto import encryption
from netpacapp.core.logs import logger


TOTP_PLAIN_RE = re.compile(r'^[A-Z2-7]{16,64}=*$')


def encrypt_totp_secret(secret):
    """Encrypts a TOTP secret for storage (plain text if no key is configured)."""

    if encryption.is_available():
        return encryption.encrypt(secret)
    logger.warning("ENCRYPTION_KEY missing — TOTP secret is stored unencrypted")
    return secret


def decrypt_totp_secret(stored):
    """Returns (secret, needs_reencrypt) for a stored TOTP secret."""

    if not stored:
        return None, False
    if TOTP_PLAIN_RE.match(stored):
        return stored, encryption.is_available()
    try:
        return encryption.decrypt(stored), False
    except Exception as e:
        logger.critical(
            f"Cannot decrypt TOTP secret ({type(e).__name__}) — ENCRYPTION_KEY in secret.env is missing or was changed. "
            "Affected users can't log in until their TOTP is reset, see docs/troubleshooting.md 'Lost or changed ENCRYPTION_KEY'."
        )
        return None, False


TOTP_VALID_WINDOW = 1


def match_totp_counter(secret, code):
    """Returns the time step a TOTP code belongs to (±1 step), or None."""

    code = (code or "").strip()
    if not re.fullmatch(r'\d{6}', code):
        return None
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // totp.interval
    for counter in range(current - TOTP_VALID_WINDOW, current + TOTP_VALID_WINDOW + 1):
        if hmac.compare_digest(totp.generate_otp(counter), code):
            return counter
    return None


def consume_totp_code(cur, username, secret, code):
    """Checks a TOTP code and marks it as used, so it can't be used twice."""

    counter = match_totp_counter(secret, code)
    if counter is None:
        return False
    cur.execute("""
        UPDATE user SET totp_last_counter = %s
        WHERE name = %s AND (totp_last_counter IS NULL OR totp_last_counter < %s)
    """, (counter, username, counter))
    return cur.rowcount == 1
