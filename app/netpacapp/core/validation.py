import re
import urllib.parse


MAX_SCRIPT_VARS = 10

MAX_USERNAME_LENGTH = 100

# bcrypt ignores everything after 72 bytes
MAX_PASSWORD_BYTES = 72

MAX_FORKS = 100

FORKS_RE = re.compile(r"^[0-9]{1,3}\Z")

MAX_HOSTNAME_LENGTH = 255

HOSTNAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]*\Z')


def validate_hostname(hostname):
    """Returns an error message if the hostname is invalid, else None."""

    if not hostname:
        return "Hostname is required"
    if len(hostname) > MAX_HOSTNAME_LENGTH:
        return f"Hostname is too long (max. {MAX_HOSTNAME_LENGTH} characters)"
    if not HOSTNAME_RE.match(hostname):
        return "Hostname may only contain letters, numbers, dots, colons, dashes and underscores (no spaces)"
    return None


def parse_var_count(value) -> int:
    """Returns the number of script variables, limited to MAX_SCRIPT_VARS."""

    try:
        count = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, min(count, MAX_SCRIPT_VARS))


def parse_forks(value):
    """Returns (forks, error) for the optional number of Ansible forks; empty means Ansible's own default."""

    text = "" if value is None else str(value).strip()
    if not text:
        return None, None
    if not FORKS_RE.match(text) or not 1 <= int(text) <= MAX_FORKS:
        return None, f"Forks must be a whole number from 1 to {MAX_FORKS}"
    return int(text), None


def forks_info(forks):
    """Returns the forks as dict entry for job payloads and the job history; empty if not set."""

    return {"forks": forks} if forks else {}


def forks_args(forks):
    """Returns the ansible-playbook arguments for the number of forks."""

    return ["--forks", str(forks)] if forks else []


def same_server(url, other):
    """True if two URLs point to the same server; a saved password or token must not be sent to another one."""

    def server(value):
        """Returns protocol, host and port of a URL."""

        try:
            parsed = urllib.parse.urlsplit(value or "")
        except ValueError:
            return value
        return parsed.scheme.lower(), parsed.netloc.rsplit("@", 1)[-1].lower().removesuffix(
            {"https": ":443", "http": ":80"}.get(parsed.scheme.lower(), ""))

    return server(url) == server(other)


def validate_password(password: str) -> str | None:
    """Returns an error message if the password is too weak, else None."""

    if len(password) < 8:
        return "Password must be at least 8 characters"
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return f"Password is too long (max. {MAX_PASSWORD_BYTES} characters, special letters like ä count twice)"
    if not re.search(r'[A-Z]', password):
        return "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return "Password must contain at least one lowercase letter"
    if not re.search(r'[0-9]', password):
        return "Password must contain at least one number"
    if not re.search(r'[^A-Za-z0-9]', password):
        return "Password must contain at least one special character"
    return None


def parse_extra_vars(raw):
    """Parses 'Key=Value' lines into a dict."""

    extra_vars = {}
    for line in (raw or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if key:
                extra_vars[key] = value
    return extra_vars
