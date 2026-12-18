import io
import json
import subprocess
import urllib.error

import pytest

from netpacapp.services.secret_backends import (BitwardenClient, SecretBackendError, VaultClient, clean_reference, make_client,
                             parse_backend_form, parse_bitwarden_reference, parse_vault_reference)

BW_ID = "2863ced6-eba6-48ba-a6d9-b1d100aea4ce"


# --------------------
#   References
# --------------------
@pytest.mark.parametrize("value, expected", [
    ("network/core#password", ("network/core", "password")),
    ("/network/core/#password", ("network/core", "password")),
    (" core#ssh_key ", ("core", "ssh_key")),
    ("a/b@c/d-e#f.g", ("a/b@c/d-e", "f.g")),
])
def test_valid_vault_reference(value, expected):
    assert parse_vault_reference(value) == expected


@pytest.mark.parametrize("value", ["", "network/core", "#password", "network/core#", "network/../x#y",
                                   "net work#x", "a//b#x", "a#b c", None])
def test_invalid_vault_reference(value):
    with pytest.raises(SecretBackendError):
        parse_vault_reference(value)


def test_bitwarden_reference_is_a_uuid():
    assert parse_bitwarden_reference(f" {BW_ID.upper()} ") == BW_ID
    for value in ("", "my-secret", BW_ID + "x", None):
        with pytest.raises(SecretBackendError):
            parse_bitwarden_reference(value)


def test_clean_reference_normalizes():
    assert clean_reference("vault", "/a/b/#c") == "a/b#c"
    assert clean_reference("bitwarden", BW_ID.upper()) == BW_ID
    with pytest.raises(SecretBackendError):
        clean_reference("other", "x")


# --------------------
#   Backend form
# --------------------
VAULT_FORM = {"name": "Vault prod", "backend_type": "vault", "url": "https://vault.example:8200/", "verify_tls": "on",
              "vault_mount": "/secret/", "auth_method": "approle", "role_id": "role-1", "credential": "secret-1"}


def test_vault_form():
    data, error = parse_backend_form(VAULT_FORM)
    assert error is None
    assert data["url"] == "https://vault.example:8200"
    assert data["vault_mount"] == "secret" and data["role_id"] == "role-1" and data["credential"] == "secret-1"
    assert data["verify_tls"] is True


@pytest.mark.parametrize("change, message", [
    ({"url": ""}, "URL is required"),
    ({"url": "vault.example"}, "https://"),
    ({"url": "https://user:pw@vault.example"}, "login data"),
    ({"role_id": ""}, "Role ID"),
    ({"credential": ""}, "Secret ID"),
    ({"auth_method": "token", "credential": ""}, "Token"),
    ({"auth_method": "ldap"}, "authentication"),
    ({"vault_mount": "a b"}, "mount"),
    ({"name": ""}, "Name"),
    ({"backend_type": "keepass"}, "type"),
    ({"ca_cert": "not a cert"}, "PEM"),
])
def test_invalid_vault_form(change, message):
    data, error = parse_backend_form({**VAULT_FORM, **change})
    assert data is None and message in error


def test_bitwarden_form_needs_only_the_token():
    data, error = parse_backend_form({"name": "BW", "backend_type": "bitwarden", "credential": "0.abc:def"})
    assert error is None
    assert data["url"] == "" and data["auth_method"] is None and data["vault_mount"] is None
    assert parse_backend_form({"name": "BW", "backend_type": "bitwarden"})[1] == "Access token is required"


def test_editing_keeps_the_credential():
    existing = {"backend_type": "vault", "credential_set": True, "auth_method": "approle",
                "url": "https://vault.example:8200"}
    data, error = parse_backend_form({**VAULT_FORM, "credential": ""}, existing)
    assert error is None and data["credential"] is None


def test_editing_needs_a_new_credential_for_another_auth_method():
    existing = {"backend_type": "vault", "credential_set": True, "auth_method": "approle",
                "url": "https://vault.example:8200"}
    assert parse_backend_form({**VAULT_FORM, "auth_method": "token", "credential": ""}, existing)[1] == "Token is required"


def test_type_of_a_backend_cant_change():
    existing = {"backend_type": "bitwarden", "credential_set": True, "auth_method": None}
    assert "can't be changed" in parse_backend_form(VAULT_FORM, existing)[1]


# --------------------
#   Vault / OpenBao
# --------------------
class FakeVault:
    """Answers like Vault; records every request."""

    def __init__(self, secrets=None, fail=None):
        self.secrets = secrets or {}
        self.fail = fail or {}
        self.requests = []

    def __call__(self, request, timeout, context):
        path = request.full_url.split("/v1/", 1)[1]
        body = json.loads(request.data) if request.data else None
        self.requests.append((request.get_method(), path, dict(request.header_items()), body))
        if path in self.fail:
            code, errors = self.fail[path]
            raise urllib.error.HTTPError(request.full_url, code, "error", {},
                                         io.BytesIO(json.dumps({"errors": errors}).encode()))
        if path == "auth/approle/login":
            if body != {"role_id": "role-1", "secret_id": "secret-1"}:
                raise urllib.error.HTTPError(request.full_url, 400, "error", {},
                                             io.BytesIO(b'{"errors": ["invalid role or secret ID"]}'))
            return io.BytesIO(json.dumps({"auth": {"client_token": "hvs.job"}}).encode())
        if path == "auth/token/lookup-self":
            return io.BytesIO(json.dumps({"data": {"policies": ["default", "netpac-read"]}}).encode())
        if path == "auth/token/revoke-self":
            return io.BytesIO(b"")
        if path.startswith("secret/data/"):
            key = path[len("secret/data/"):]
            if key not in self.secrets:
                raise urllib.error.HTTPError(request.full_url, 404, "not found", {}, io.BytesIO(b'{"errors": []}'))
            return io.BytesIO(json.dumps({"data": {"data": self.secrets[key], "metadata": {}}}).encode())
        raise AssertionError(f"unexpected request {path}")


def vault_client(fake, auth_method="approle", **kwargs):
    credential = "secret-1" if auth_method == "approle" else "hvs.static"
    return VaultClient("https://vault.example:8200", "secret", auth_method, credential, role_id="role-1",
                       opener=fake, **kwargs)


def test_vault_approle_reads_a_field_and_revokes_the_token():
    fake = FakeVault({"network/core": {"username": "admin", "password": "s3cret"}})
    client = vault_client(fake, namespace="team-a")
    assert client.fetch("network/core#password") == "s3cret"
    assert client.fetch("network/core#username") == "admin"
    client.close()

    methods_paths = [(m, p) for m, p, _, _ in fake.requests]
    assert methods_paths == [("POST", "auth/approle/login"), ("GET", "secret/data/network/core"),
                             ("POST", "auth/token/revoke-self")]
    headers = fake.requests[1][2]
    assert headers["X-vault-token"] == "hvs.job" and headers["X-vault-namespace"] == "team-a"
    assert "X-vault-token" not in fake.requests[0][2]


def test_vault_static_token_is_not_revoked():
    fake = FakeVault({"core": {"password": "x"}})
    client = vault_client(fake, auth_method="token")
    assert client.fetch("core#password") == "x"
    client.close()
    assert [p for _, p, _, _ in fake.requests] == ["secret/data/core"]
    assert fake.requests[0][2]["X-vault-token"] == "hvs.static"


def test_vault_missing_field_lists_the_fields_but_no_values():
    client = vault_client(FakeVault({"core": {"user": "admin", "pass": "s3cret"}}))
    with pytest.raises(SecretBackendError) as e:
        client.fetch("core#password")
    assert "fields: pass, user" in str(e.value) and "s3cret" not in str(e.value)


@pytest.mark.parametrize("fail, message", [
    ({"secret/data/core": (403, ["permission denied"])}, "denied reading 'secret/core' (HTTP 403): permission denied"),
    ({"secret/data/core": (307, [])}, "redirected"),
    ({"secret/data/core": (500, ["internal"])}, "HTTP 500"),
    ({"auth/approle/login": (400, ["invalid secret id"])}, "rejected the AppRole login"),
])
def test_vault_errors_are_clear(fail, message):
    client = vault_client(FakeVault({"core": {"password": "x"}}, fail=fail))
    with pytest.raises(SecretBackendError) as e:
        client.fetch("core#password")
    assert message in str(e.value)


def test_vault_secret_not_found():
    with pytest.raises(SecretBackendError, match="not found"):
        vault_client(FakeVault()).fetch("nothing#x")


def test_vault_unreachable():
    def opener(request, timeout, context):
        raise urllib.error.URLError("Connection refused")
    with pytest.raises(SecretBackendError, match="not reachable: Connection refused"):
        vault_client(opener).fetch("core#password")


def test_vault_test_shows_policies():
    assert vault_client(FakeVault()).test() == "Login OK (policies: netpac-read)"


# --------------------
#   Bitwarden Secrets Manager
# --------------------
class FakeBws:
    """Answers like the bws CLI; records the calls."""

    def __init__(self, returncode=0, stdout=None, stderr=""):
        self.calls = []
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr

    def __call__(self, args, env, capture_output, text, timeout):
        self.calls.append((args, env))
        stdout = self.stdout if self.stdout is not None else json.dumps(
            {"id": args[-1], "key": "core-admin", "value": "s3cret", "note": ""} if args[-3:-1] == ["secret", "get"]
            else [{"id": "p1"}, {"id": "p2"}])
        return subprocess.CompletedProcess(args, self.returncode, stdout, self.stderr)


def test_bitwarden_reads_a_secret_with_the_token_in_the_environment():
    fake = FakeBws()
    client = BitwardenClient("0.token:key", server_url="https://vault.bitwarden.eu", runner=fake, binary="/usr/local/bin/bws")
    assert client.fetch(BW_ID) == "s3cret"
    assert client.fetch(BW_ID) == "s3cret"
    assert len(fake.calls) == 1
    args, env = fake.calls[0]
    assert args == ["/usr/local/bin/bws", "--output", "json", "--color", "no", "secret", "get", BW_ID]
    assert env["BWS_ACCESS_TOKEN"] == "0.token:key" and env["BWS_SERVER_URL"] == "https://vault.bitwarden.eu"
    assert not any("0.token" in a for a in args)


def test_bitwarden_error_hides_the_token():
    fake = FakeBws(returncode=1, stdout="", stderr="Error: access token 0.token:key is invalid")
    with pytest.raises(SecretBackendError) as e:
        BitwardenClient("0.token:key", runner=fake, binary="bws").fetch(BW_ID)
    assert "0.token" not in str(e.value) and "***" in str(e.value)


def test_bitwarden_without_cli(monkeypatch, tmp_path):
    monkeypatch.setenv("NETPAC_BWS_PATH", str(tmp_path / "missing"))
    with pytest.raises(SecretBackendError, match="'bws' is not installed"):
        BitwardenClient("t", runner=FakeBws()).fetch(BW_ID)


def test_bitwarden_test_counts_projects():
    assert BitwardenClient("t", runner=FakeBws(), binary="bws").test() == "Login OK (2 projects visible)"


def test_make_client_picks_the_type():
    vault = make_client({"backend_type": "vault", "url": "https://v", "vault_mount": "kv", "auth_method": "token"}, "t")
    bitwarden = make_client({"backend_type": "bitwarden", "url": None}, "t")
    assert isinstance(vault, VaultClient) and vault.mount == "kv"
    assert isinstance(bitwarden, BitwardenClient) and bitwarden.server_url is None


def test_stored_credential_is_not_sent_to_another_server():
    existing = {"backend_type": "vault", "credential_set": True, "auth_method": "approle",
                "url": "https://vault.example:8200"}
    changed = {**VAULT_FORM, "url": "https://other.example:8200"}
    assert "another server" in parse_backend_form({**changed, "credential": ""}, existing)[1]
    assert parse_backend_form(changed, existing)[0]["credential"] == "secret-1"
