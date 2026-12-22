"""RADIUS login: settings, client with Message-Authenticator check, shared secret."""

import inspect
import os

import pyrad.packet
from pyrad.client import Client
from pyrad.dictionary import Dictionary

from netpacapp.core.config import CONFIG_DIR
from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger


def load_radius_config():
    """Loads the RADIUS settings (without the secret)."""

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT server, port, encrypted_secret, timeout FROM radius WHERE id = 1")
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row:
        return {'server_host': '', 'server_port': 1812, 'secret_set': False, 'timeout': 5}

    server_host, server_port, encrypted_secret, timeout = row
    return {
        'server_host': server_host or '',
        'server_port': server_port or 1812,
        'secret_set': bool(encrypted_secret),
        'timeout': timeout or 5
    }


def radius_is_configured():
    """True if a RADIUS server and its shared secret are saved (the login page then offers RADIUS)."""

    try:
        conn = get_db()
    except Exception:
        return False
    cur = conn.cursor()
    try:
        cur.execute("SELECT server, encrypted_secret FROM radius WHERE id = 1")
        row = cur.fetchone()
        return bool(row and row[0] and row[1])
    except Exception:
        return False
    finally:
        cur.close()
        conn.close()


RADIUS_ENFORCE_MA = "enforce_ma" in inspect.signature(Client.__init__).parameters

RADIUS_TIMEOUT_HINT = ("No valid reply from the RADIUS server — it is unreachable, the shared secret is wrong, "
                       "or the server doesn't send a Message-Authenticator (required against BlastRADIUS)")

RADIUS_CAN_VERIFY_MA = hasattr(pyrad.packet.Packet, "verify_message_authenticator")

RADIUS_MA_MISSING_HINT = ("The RADIUS reply has no valid Message-Authenticator — enable it on the RADIUS server "
                          "(required against BlastRADIUS, CVE-2024-3596)")


def make_radius_client(server_host, server_port, secret, timeout):
    """Creates a RADIUS client that requires a Message-Authenticator if supported."""

    options = {"enforce_ma": True} if RADIUS_ENFORCE_MA else {}
    return Client(
        server=server_host,
        authport=server_port,
        secret=secret.encode(),
        dict=Dictionary(os.path.join(CONFIG_DIR, "dictionary")),
        timeout=timeout,
        **options
    )


def radius_reply_is_authentic(req, reply, secret):
    """Returns True if a RADIUS reply carries a valid Message-Authenticator (BlastRADIUS protection)."""

    if RADIUS_ENFORCE_MA or not RADIUS_CAN_VERIFY_MA:
        return True
    if not getattr(reply, "message_authenticator", None):
        return False
    try:
        return reply.verify_message_authenticator(secret=secret.encode(),
                                                  original_authenticator=req.authenticator,
                                                  original_code=req.code)
    except Exception as e:
        logger.error(f"RADIUS Message-Authenticator check failed: {e}")
        return False


def get_radius_secret():
    """Returns the decrypted RADIUS shared secret, or None."""

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT encrypted_secret FROM radius WHERE id = 1")
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row or not row[0]:
        return None

    try:
        return encryption.decrypt(row[0])
    except Exception as e:
        logger.error(f"Failed to decrypt RADIUS secret: {e}")
        return None


if not RADIUS_ENFORCE_MA and not RADIUS_CAN_VERIFY_MA:
    logger.warning("The installed pyrad version can't verify the Message-Authenticator of RADIUS replies "
                   "(BlastRADIUS, CVE-2024-3596). Update pyrad to close this.")
