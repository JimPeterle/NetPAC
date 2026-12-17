"""Secrets for jobs: local (encrypted) or read from external backends when a job starts."""

import os
import re
import tempfile

from netpacapp.services.secret_backends import SecretBackendError, make_client

from netpacapp.core.audit import audit
from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db


SECRET_TYPES = {"password": "Password", "ssh_key": "SSH key", "vault_password": "Vault password"}


def normalize_private_key(text):
    """Normalizes line endings of a pasted private key; ssh needs a trailing newline."""

    return text.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"


def load_private_key(text, passphrase=None):
    """Loads an OpenSSH or PEM private key; raises ValueError if it is invalid or the passphrase is wrong."""

    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    data = text.encode()
    password = passphrase.encode() if passphrase else None
    for loader in (serialization.load_ssh_private_key, serialization.load_pem_private_key):
        try:
            return loader(data, password=password)
        except (ValueError, TypeError):
            continue
        except UnsupportedAlgorithm as e:
            raise ValueError(f"This key type can't be read on the server ({e}) — for passphrase-protected OpenSSH keys "
                             "the Python package bcrypt is required")
    raise ValueError("Invalid private key or wrong passphrase")


def unencrypted_private_key(text, passphrase=None):
    """Returns the key in OpenSSH format without passphrase, as ssh can't ask for it in a background job."""

    from cryptography.hazmat.primitives import serialization

    if not passphrase:
        return normalize_private_key(text)
    key = load_private_key(text, passphrase)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption()).decode()


def write_private_file(content, prefix, temp_files):
    """Writes content to a temporary file only the NetPAC user can read and remembers it for cleanup."""

    fd, file_path = tempfile.mkstemp(prefix=prefix)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    temp_files.append(file_path)
    return file_path


def remove_temp_files(temp_files):
    """Deletes the temporary key and vault files of a job."""

    for file_path in temp_files:
        try:
            os.remove(file_path)
        except OSError:
            # the temporary file is already gone
            pass


BACKEND_KEYS = ("backend_id", "name", "backend_type", "url", "verify_tls", "ca_cert", "vault_mount", "vault_namespace",
                "auth_method", "role_id", "encrypted_credential", "last_test_at", "last_test_result")


def load_secret_backends(cur, backend_id=None):
    """Returns the external secret backends (all, or the one with this ID) as dicts."""

    sql = f"SELECT {', '.join(BACKEND_KEYS)} FROM secret_backends"
    if backend_id is None:
        cur.execute(sql + " ORDER BY name")
    else:
        cur.execute(sql + " WHERE backend_id = %s", (backend_id,))
    backends = []
    for row in cur.fetchall():
        backend = dict(zip(BACKEND_KEYS, row))
        backend["credential_set"] = bool(backend["encrypted_credential"])
        backends.append(backend)
    return backends


def secret_backend_map():
    """Returns {backend_id: backend} for the secret forms."""

    conn = get_db()
    cur = conn.cursor()
    try:
        return {b["backend_id"]: b for b in load_secret_backends(cur)}
    finally:
        cur.close()
        conn.close()


def backend_client(backend):
    """Returns a client for a stored backend; raises SecretBackendError if it can't be used."""

    if not backend["encrypted_credential"]:
        raise SecretBackendError(f"Secret backend '{backend['name']}' has no credential")
    try:
        credential = encryption.decrypt(backend["encrypted_credential"])
    except Exception as e:
        raise SecretBackendError(f"The credential of secret backend '{backend['name']}' can't be decrypted") from e
    return make_client(backend, credential)


def fetch_external_secret(cur, clients, name, backend_id, reference):
    """Reads one value from an external backend, reusing the client (and its login) within a job."""

    if backend_id not in clients:
        backends = load_secret_backends(cur, backend_id) if backend_id else []
        if not backends:
            raise ValueError(f"Secret '{name}' uses a secret backend that no longer exists")
        try:
            clients[backend_id] = (backends[0], backend_client(backends[0]))
        except SecretBackendError as e:
            raise ValueError(f"Secret '{name}' could not be loaded: {e}") from e
    backend, client = clients[backend_id]
    try:
        return backend, client.fetch(reference)
    except SecretBackendError as e:
        raise ValueError(f"Secret '{name}' could not be loaded from {backend['name']}: {e}") from e


def job_user(cur, job_id):
    """Returns the user who started a job, for the audit log."""

    if job_id is None:
        return "executor"
    cur.execute("SELECT user_id FROM history_jobs WHERE job_id = %s", (job_id,))
    row = cur.fetchone()
    return row[0] if row else "executor"


def prepare_job_secrets(cur, secret_names, env, temp_files, job_id=None):
    """Loads the selected secrets into the job environment and returns the matching Ansible arguments.

    Local secrets are decrypted; external ones are read from Vault / OpenBao or Bitwarden right now,
    so a rotated password is used by the next job without changes in NetPAC.
    """

    ansible_args = []
    key_passed = False
    clients = {}
    try:
        for num, name in enumerate(secret_names, 1):
            if not name:
                continue
            cur.execute("""SELECT secret_type, username, encrypted_password, encrypted_passphrase, source, backend_id,
                                  reference, passphrase_reference
                           FROM secrets WHERE name = %s""", (name,))
            row = cur.fetchone()
            if not row:
                raise ValueError(f"Secret '{name}' not found (deleted or renamed?)")

            secret_type, username, value_enc, passphrase_enc, source, backend_id, reference, passphrase_ref = row
            if (source or "local") == "local":
                if not value_enc:
                    raise ValueError(f"Secret '{name}' has no stored value — edit it and enter the value again")
                value = encryption.decrypt(value_enc)
                passphrase = encryption.decrypt(passphrase_enc) if passphrase_enc else None
            else:
                backend, value = fetch_external_secret(cur, clients, name, backend_id, reference)
                passphrase = None
                if secret_type == "ssh_key" and passphrase_ref:
                    passphrase = fetch_external_secret(cur, clients, name, backend_id, passphrase_ref)[1]
                if secret_type == "ssh_key":
                    value = normalize_private_key(value)
                audit("secret.fetch", name, f"job #{job_id}, from {backend['name']}", user=job_user(cur, job_id))

            env[f"SECRET_{num}_TYPE"] = secret_type
            env[f"SECRET_{num}_USERNAME"] = username or ""

            if secret_type == "ssh_key":
                try:
                    key_text = unencrypted_private_key(value, passphrase)
                except ValueError as e:
                    raise ValueError(f"Secret '{name}': {e}") from e
                key_file = write_private_file(key_text, "netpac_key_", temp_files)
                env[f"SECRET_{num}_KEYFILE"] = key_file
                if not key_passed:
                    ansible_args += ["--private-key", key_file] + (["--user", username] if username else [])
                    key_passed = True
            elif secret_type == "vault_password":
                vault_file = write_private_file(value, "netpac_vault_", temp_files)
                env[f"SECRET_{num}_VAULTFILE"] = vault_file
                ansible_args += ["--vault-id", f"{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}@{vault_file}"]
            else:
                env[f"SECRET_{num}_PASSWORD"] = value
    finally:
        for _, client in clients.values():
            client.close()
    return ansible_args
