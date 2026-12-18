"""Reads secrets from external backends: HashiCorp Vault / OpenBao (KV v2) and Bitwarden Secrets Manager.

Only references (path and field, or a secret ID) are stored in NetPAC; the value is read when a job starts.
Network access and the Bitwarden CLI go through an opener and a runner that tests can replace;
the database and the encryption of the backend credentials stay in netpac.py.
"""

import json
import os
import re
import shutil
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from netpacapp.core.validation import same_server


BACKEND_TYPES = {"vault": "Vault / OpenBao", "bitwarden": "Bitwarden"}

VAULT_AUTH_METHODS = {"approle": "AppRole", "token": "Token"}

SECRET_SOURCES = {"local": "Stored in NetPAC", **BACKEND_TYPES}

TIMEOUT_SECONDS = 20

NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,100}\Z")
MOUNT_RE = re.compile(r"^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*\Z")
VAULT_PATH_RE = re.compile(r"^[A-Za-z0-9_.@-]+(/[A-Za-z0-9_.@-]+)*\Z")
VAULT_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}\Z")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")

BWS_SEARCH_PATHS = ("/usr/local/bin/bws", "/usr/bin/bws", os.path.expanduser("~/bin/bws"))


class SecretBackendError(Exception):
    """Raised when a secret can't be read; the message is shown to the user and never contains a secret value."""


# --------------------
#   Validation of forms and references
# --------------------
def clean_url(value, required):
    """Returns (base URL without trailing slash, error)."""

    url = (value or "").strip().rstrip("/")
    if not url:
        return ("", "URL is required") if required else ("", None)
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc or any(c.isspace() for c in url):
        return None, "URL must start with https:// or http://"
    if parsed.query or parsed.fragment or parsed.username:
        return None, "URL must not contain a query, a fragment or login data"
    return url, None


def parse_backend_form(form, existing=None):
    """Returns (data, error) for the backend form; existing holds the stored backend when editing.

    data["credential"] is the new plain credential, or None to keep the stored one.
    """

    name = (form.get("name") or "").strip()
    backend_type = form.get("backend_type") or ""
    if not NAME_RE.match(name):
        return None, "Name is required (max. 100 characters: letters, digits, space, _ . -)"
    if backend_type not in BACKEND_TYPES:
        return None, "Invalid backend type"
    if existing is not None and existing["backend_type"] != backend_type:
        return None, "The type of a backend can't be changed — create a new backend instead"

    url, error = clean_url(form.get("url"), required=backend_type == "vault")
    if error:
        return None, error

    ca_cert = (form.get("ca_cert") or "").strip()
    if ca_cert:
        if "-----BEGIN CERTIFICATE-----" not in ca_cert:
            return None, "CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----)"
        try:
            ssl.create_default_context(cadata=ca_cert)
        except (ssl.SSLError, ValueError):
            return None, "CA certificate can't be read"

    credential = (form.get("credential") or "").strip()
    data = {"name": name, "backend_type": backend_type, "url": url, "verify_tls": bool(form.get("verify_tls")),
            "ca_cert": ca_cert or None, "vault_mount": None, "vault_namespace": None, "auth_method": None,
            "role_id": None, "credential": credential or None}

    if backend_type == "vault":
        mount = (form.get("vault_mount") or "secret").strip().strip("/")
        namespace = (form.get("vault_namespace") or "").strip().strip("/")
        auth_method = form.get("auth_method") or "approle"
        role_id = (form.get("role_id") or "").strip()
        if not MOUNT_RE.match(mount) or len(mount) > 255:
            return None, "Invalid KV mount (e.g. secret or kv/network)"
        if namespace and (not MOUNT_RE.match(namespace) or len(namespace) > 255):
            return None, "Invalid namespace"
        if auth_method not in VAULT_AUTH_METHODS:
            return None, "Invalid authentication method"
        if auth_method == "approle":
            if not role_id or len(role_id) > 255 or any(c.isspace() for c in role_id):
                return None, "Role ID is required for AppRole"
        else:
            role_id = ""
        data.update(vault_mount=mount, vault_namespace=namespace or None, auth_method=auth_method, role_id=role_id or None)

    # A saved credential is only for the server it was entered for
    if existing is not None and not credential and not same_server(url, existing.get("url")):
        return None, "The URL points to another server — enter the credential again"
    credential_needed = existing is None or not existing.get("credential_set") or \
        (existing.get("auth_method") or None) != data["auth_method"]
    if credential_needed and not credential:
        return None, {"approle": "Secret ID is required", "token": "Token is required"}.get(
            data["auth_method"], "Access token is required")
    if credential and (len(credential) > 4000 or any(c.isspace() for c in credential)):
        return None, "Invalid credential"
    return data, None


def parse_vault_reference(value):
    """Returns (path, field) from 'path/to/secret#field'; raises SecretBackendError if invalid."""

    path, sep, field = (value or "").strip().partition("#")
    path = path.strip().strip("/")
    field = field.strip()
    if not sep or not path or not field:
        raise SecretBackendError("Vault reference must look like path/to/secret#field (e.g. network/core#password)")
    if not VAULT_PATH_RE.match(path) or ".." in path.split("/") or len(path) > 400:
        raise SecretBackendError(f"Invalid Vault path '{path}'")
    if not VAULT_FIELD_RE.match(field):
        raise SecretBackendError(f"Invalid Vault field '{field}'")
    return path, field


def parse_bitwarden_reference(value):
    """Returns the secret ID (a UUID); raises SecretBackendError if invalid."""

    secret_id = (value or "").strip()
    if not UUID_RE.match(secret_id):
        raise SecretBackendError("Bitwarden reference must be the ID of the secret "
                                 "(e.g. 2863ced6-eba6-48ba-a6d9-b1d100aea4ce)")
    return secret_id.lower()


def clean_reference(backend_type, value):
    """Returns the normalized reference for a backend type; raises SecretBackendError if invalid."""

    if backend_type == "vault":
        path, field = parse_vault_reference(value)
        return f"{path}#{field}"
    if backend_type == "bitwarden":
        return parse_bitwarden_reference(value)
    raise SecretBackendError("Unknown secret backend type")


# --------------------
#   HTTP helpers
# --------------------
class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuses redirects: urllib would send the Vault token along to the new address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Returns None, so the redirect ends as an HTTP error."""

        return None


def tls_context(verify, ca_cert=None):
    """Returns the TLS context: system CAs plus an optional own CA; without verification only on purpose."""

    context = ssl.create_default_context(cadata=ca_cert) if ca_cert else ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def open_url(request, timeout, context):
    """Opens a URL without following redirects."""

    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirects())
    return opener.open(request, timeout=timeout)


def vault_errors(error):
    """Returns Vault's error messages from an error response, shortened to one line."""

    try:
        body = json.loads(error.read(4000) or b"{}")
    except (ValueError, AttributeError, OSError):
        return ""
    errors = body.get("errors") if isinstance(body, dict) else None
    if not isinstance(errors, list):
        return ""
    return " ".join("; ".join(str(e) for e in errors).split())[:300]


# --------------------
#   HashiCorp Vault / OpenBao
# --------------------
class VaultClient:
    """Reads KV v2 secrets; one client per job, so the AppRole token lives only while the job starts."""

    def __init__(self, url, mount, auth_method, credential, role_id=None, namespace=None, verify=True,
                 ca_cert=None, opener=open_url):
        self.url = url.rstrip("/")
        self.mount = mount.strip("/")
        self.auth_method = auth_method
        self.credential = credential
        self.role_id = role_id
        self.namespace = namespace
        self.context = tls_context(verify, ca_cert)
        self.opener = opener
        self.token = None
        self.cache = {}

    def request(self, method, path, body=None, token=None):
        """Sends one request to the Vault API and returns the JSON answer."""

        headers = {"Accept": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        if self.namespace:
            headers["X-Vault-Namespace"] = self.namespace
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(f"{self.url}/v1/{path}", data=data, headers=headers, method=method)
        try:
            with self.opener(request, timeout=TIMEOUT_SECONDS, context=self.context) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            detail = vault_errors(e)
            reason = f": {detail}" if detail else ""
            if 300 <= e.code < 400:
                raise SecretBackendError(f"Vault redirected the request (HTTP {e.code}) — enter the address of the "
                                         "active node or the load balancer") from e
            raise VaultHTTPError(e.code, reason) from e
        except urllib.error.URLError as e:
            raise SecretBackendError(f"Vault is not reachable: {e.reason}") from e
        except (TimeoutError, OSError) as e:
            raise SecretBackendError(f"Vault is not reachable: {e}") from e
        except ValueError as e:
            raise SecretBackendError("Vault did not answer with JSON — check the URL") from e

    def login(self):
        """Returns a Vault token: the stored one, or a new one from an AppRole login."""

        if self.token:
            return self.token
        if self.auth_method == "token":
            self.token = self.credential
            return self.token
        try:
            answer = self.request("POST", "auth/approle/login", {"role_id": self.role_id, "secret_id": self.credential})
        except VaultHTTPError as e:
            raise SecretBackendError(f"Vault rejected the AppRole login (HTTP {e.code}){e.reason} — "
                                     "check role ID and secret ID") from e
        token = (answer.get("auth") or {}).get("client_token") if isinstance(answer, dict) else None
        if not token:
            raise SecretBackendError("Vault answered the AppRole login without a token")
        self.token = token
        return token

    def read(self, path):
        """Returns the data of a KV v2 secret (cached for the lifetime of the client)."""

        if path in self.cache:
            return self.cache[path]
        token = self.login()
        api_path = f"{urllib.parse.quote(self.mount)}/data/{urllib.parse.quote(path)}"
        try:
            answer = self.request("GET", api_path, token=token)
        except VaultHTTPError as e:
            where = f"{self.mount}/{path}"
            if e.code == 404:
                raise SecretBackendError(f"Vault secret '{where}' not found (KV v2 mount '{self.mount}')") from e
            if e.code in (401, 403):
                raise SecretBackendError(f"Vault denied reading '{where}' (HTTP {e.code}){e.reason} — "
                                         "check the policy of NetPAC's token or role") from e
            raise SecretBackendError(f"Vault answered with HTTP {e.code} when reading '{where}'{e.reason}") from e
        data = ((answer or {}).get("data") or {}).get("data") if isinstance(answer, dict) else None
        if not isinstance(data, dict):
            raise SecretBackendError(f"Vault secret '{self.mount}/{path}' is no KV v2 secret")
        self.cache[path] = data
        return data

    def fetch(self, reference):
        """Returns the value of 'path#field'."""

        path, field = parse_vault_reference(reference)
        data = self.read(path)
        if field not in data:
            fields = ", ".join(sorted(map(str, data))) or "none"
            raise SecretBackendError(f"Vault secret '{self.mount}/{path}' has no field '{field}' (fields: {fields})")
        value = data[field]
        if value is None or isinstance(value, (dict, list)):
            raise SecretBackendError(f"Field '{field}' of Vault secret '{self.mount}/{path}' is no text")
        return str(value)

    def test(self):
        """Logs in and checks the token; returns a short description."""

        token = self.login()
        try:
            answer = self.request("GET", "auth/token/lookup-self", token=token)
        except VaultHTTPError as e:
            raise SecretBackendError(f"Vault rejected the token (HTTP {e.code}){e.reason}") from e
        data = (answer.get("data") or {}) if isinstance(answer, dict) else {}
        policies = ", ".join(p for p in data.get("policies") or [] if p != "default") or "default only"
        return f"Login OK (policies: {policies})"

    def close(self):
        """Revokes the token of an AppRole login; a stored token is kept."""

        if self.auth_method == "approle" and self.token:
            try:
                self.request("POST", "auth/token/revoke-self", {}, token=self.token)
            except SecretBackendError:
                # the token expires by itself
                pass
            self.token = None
        self.cache = {}


class VaultHTTPError(SecretBackendError):
    """HTTP error from Vault, turned into a clear message by the caller."""

    def __init__(self, code, reason):
        super().__init__(f"HTTP {code}{reason}")
        self.code = code
        self.reason = reason


# --------------------
#   Bitwarden Secrets Manager (via the bws CLI)
# --------------------
def find_bws():
    """Returns the path of the Bitwarden Secrets Manager CLI, or None."""

    configured = os.environ.get("NETPAC_BWS_PATH")
    if configured:
        return configured if os.path.isfile(configured) and os.access(configured, os.X_OK) else None
    found = shutil.which("bws")
    if found:
        return found
    return next((p for p in BWS_SEARCH_PATHS if os.path.isfile(p) and os.access(p, os.X_OK)), None)


class BitwardenClient:
    """Reads secrets with the bws CLI; the access token is passed in the environment, never as an argument."""

    def __init__(self, access_token, server_url=None, runner=subprocess.run, binary=None):
        self.access_token = access_token
        self.server_url = server_url
        self.runner = runner
        self.binary = binary
        self.cache = {}

    def run(self, *args):
        """Runs bws with JSON output and returns the parsed answer."""

        binary = self.binary or find_bws()
        if not binary:
            raise SecretBackendError("The Bitwarden Secrets Manager CLI 'bws' is not installed on the NetPAC server "
                                     "(see docs/configuration.md → External secret backends)")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"),
               "BWS_ACCESS_TOKEN": self.access_token}
        if self.server_url:
            env["BWS_SERVER_URL"] = self.server_url
        try:
            result = self.runner([binary, "--output", "json", "--color", "no", *args], env=env,
                                 capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as e:
            raise SecretBackendError(f"Bitwarden did not answer within {TIMEOUT_SECONDS} seconds") from e
        except OSError as e:
            raise SecretBackendError(f"The Bitwarden CLI can't be started: {e}") from e
        if result.returncode != 0:
            detail = " ".join((result.stderr or result.stdout or "").replace(self.access_token, "***").split())[:300]
            raise SecretBackendError(f"Bitwarden: {detail or f'bws exited with code {result.returncode}'}")
        try:
            return json.loads(result.stdout)
        except ValueError as e:
            raise SecretBackendError("Bitwarden CLI did not answer with JSON") from e

    def fetch(self, reference):
        """Returns the value of the secret with this ID."""

        secret_id = parse_bitwarden_reference(reference)
        if secret_id not in self.cache:
            answer = self.run("secret", "get", secret_id)
            if not isinstance(answer, dict) or not isinstance(answer.get("value"), str):
                raise SecretBackendError(f"Bitwarden secret {secret_id} has no value")
            self.cache[secret_id] = answer["value"]
        return self.cache[secret_id]

    def test(self):
        """Lists the projects the machine account can read; returns a short description."""

        answer = self.run("project", "list")
        count = len(answer) if isinstance(answer, list) else 0
        return f"Login OK ({count} project{'' if count == 1 else 's'} visible)"

    def close(self):
        """Forgets the values read for this job."""

        self.cache = {}


def make_client(backend, credential, opener=open_url, runner=subprocess.run):
    """Returns a client for a stored backend (dict from the database) and its decrypted credential."""

    if backend["backend_type"] == "vault":
        return VaultClient(backend["url"], backend["vault_mount"] or "secret", backend["auth_method"] or "token",
                           credential, role_id=backend.get("role_id"), namespace=backend.get("vault_namespace"),
                           verify=bool(backend.get("verify_tls", True)), ca_cert=backend.get("ca_cert"), opener=opener)
    if backend["backend_type"] == "bitwarden":
        return BitwardenClient(credential, server_url=backend.get("url") or None, runner=runner)
    raise SecretBackendError("Unknown secret backend type")
