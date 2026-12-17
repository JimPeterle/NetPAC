"""Reads devices and virtual machines from NetBox and works out what a sync changes in NetPAC.

Network access goes through an opener that tests can replace; the database stays in netpac.py.
"""

import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from netpacapp.core.validation import validate_hostname


PAGE_SIZE = 500

MAX_HOSTS = 20000

TIMEOUT_SECONDS = 30

FILTER_KEYS = ("status", "site", "role", "tag")

FILTER_VALUE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}\Z")

NETWORK_OS_RE = re.compile(r"^[A-Za-z0-9_.]{1,100}\Z")

KINDS = {"device": "dcim/devices", "vm": "virtualization/virtual-machines"}


class NetBoxError(Exception):
    """Raised when NetBox can't be read; the message is shown to the user."""


def clean_url(value):
    """Returns (base URL without trailing slash, error)."""

    url = (value or "").strip().rstrip("/")
    if not url:
        return "", None
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc or any(c.isspace() for c in url):
        return None, "NetBox URL must start with https:// or http://"
    return url, None


def parse_filter(value):
    """Returns (list of slugs, error) from a comma-separated filter field."""

    values = [v.strip() for v in re.split(r"[,\s]+", value or "") if v.strip()]
    for item in values:
        if not FILTER_VALUE_RE.match(item):
            return None, f"Invalid filter value '{item}' (use the slug from NetBox, e.g. core-switch)"
    return values, None


def parse_platform_map(value):
    """Returns ({platform slug: ansible_network_os}, error) from 'slug=network_os' lines."""

    mapping = {}
    for line in (value or "").splitlines():
        line = line.strip()
        if not line:
            continue
        slug, sep, network_os = (part.strip() for part in line.partition("="))
        if not sep or not FILTER_VALUE_RE.match(slug) or not NETWORK_OS_RE.match(network_os):
            return None, f"Invalid platform line '{line}' (format: cisco-ios=cisco.ios.ios)"
        mapping[slug] = network_os
    return mapping, None


def format_platform_map(mapping):
    """Returns the platform mapping as 'slug=network_os' lines."""

    return "\n".join(f"{slug}={network_os}" for slug, network_os in mapping.items())


def clean_token(value):
    """Returns the token as NetBox expects it: without a copied 'Token '/'Bearer ' prefix and without whitespace."""

    parts = (value or "").split()
    if len(parts) > 1 and parts[0].lower() in ("token", "bearer"):
        parts = parts[1:]
    return "".join(parts)


def auth_header(token):
    """Returns the Authorization header: v2 tokens (nbt_<key>.<token>, with a dot) use Bearer, older tokens use Token."""

    token = clean_token(token)
    return f"Bearer {token}" if token.startswith("nbt_") or "." in token else f"Token {token}"


def tls_context(verify):
    """Returns the TLS context; without verification only for self-signed certificates on purpose."""

    if verify:
        return ssl.create_default_context()
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


KIND_LABELS = {"device": "devices", "vm": "virtual machines"}

# A host with one of these names runs playbooks on the NetPAC server itself (ansible_connection=local)
RESERVED_NAMES = {"localhost", "localhost.localdomain", "localhost6", "127.0.0.1", "::1", "0.0.0.0"}


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuses redirects: urllib would send the API token along to the new address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Returns None, so the redirect ends as an HTTP error."""

        return None


def open_url(request, timeout, context):
    """Opens a URL without following redirects."""

    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirects())
    return opener.open(request, timeout=timeout)


def error_detail(error):
    """Returns NetBox's reason from an error response, shortened to one line.

    NetBox answers {"detail": "..."} for login problems and {"field": ["..."]} for invalid filters.
    """

    try:
        body = json.loads(error.read(4000) or b"{}")
    except (ValueError, AttributeError, OSError):
        return ""
    if not isinstance(body, dict):
        return ""
    if body.get("detail"):
        text = str(body["detail"])
    else:
        text = "; ".join(f"{field}: {' '.join(map(str, messages)) if isinstance(messages, list) else messages}"
                         for field, messages in body.items())
    return " ".join(text.split())[:300]


def fetch_page(opener, url, token, verify, kind="device"):
    """Reads one page of a NetBox list as JSON."""

    request = urllib.request.Request(url, headers={"Authorization": auth_header(token), "Accept": "application/json"})
    try:
        with opener(request, timeout=TIMEOUT_SECONDS, context=tls_context(verify)) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        detail = error_detail(e)
        reason = f": {detail}" if detail else ""
        if e.code in (401, 403):
            raise NetBoxError(f"NetBox rejected the API token when reading {KIND_LABELS[kind]} (HTTP {e.code}){reason}") from e
        if 300 <= e.code < 400:
            raise NetBoxError(f"NetBox redirected the request (HTTP {e.code}) — enter the address NetBox really uses, "
                              "e.g. https:// instead of http://") from e
        if e.code == 400:
            raise NetBoxError(f"NetBox rejected the filters when reading {KIND_LABELS[kind]}{reason} — "
                              "use the slugs from NetBox (Settings → NetBox)") from e
        raise NetBoxError(f"NetBox answered with HTTP {e.code} when reading {KIND_LABELS[kind]}{reason} — check the URL") from e
    except urllib.error.URLError as e:
        raise NetBoxError(f"NetBox is not reachable: {e.reason}") from e
    except (TimeoutError, OSError) as e:
        raise NetBoxError(f"NetBox is not reachable: {e}") from e
    except ValueError as e:
        raise NetBoxError("NetBox did not answer with JSON — check the URL") from e


def fetch_objects(base_url, token, kind, filters, verify=True, opener=open_url):
    """Returns all devices ('device') or virtual machines ('vm') that match the filters."""

    results, offset = [], 0
    while True:
        params = [("limit", PAGE_SIZE), ("offset", offset)]
        params += [(key, value) for key in FILTER_KEYS for value in filters.get(key, [])]
        url = f"{base_url}/api/{KINDS[kind]}/?{urllib.parse.urlencode(params)}"
        data = fetch_page(opener, url, token, verify, kind)
        page = data.get("results") if isinstance(data, dict) else None
        if not isinstance(page, list):
            raise NetBoxError("NetBox did not answer with a list — check the URL")
        results.extend(page)
        if len(results) > MAX_HOSTS:
            raise NetBoxError(f"More than {MAX_HOSTS} objects — narrow the filters")
        offset += len(page)
        if not page or offset >= int(data.get("count") or 0):
            return results


def nested_name(value, key="name"):
    """Returns a field of a nested NetBox object, or None."""

    return str(value[key]) if isinstance(value, dict) and value.get(key) is not None else None


def ip_address(value):
    """Returns the address of a NetBox IP object ('10.0.0.1/24' → '10.0.0.1'), or None."""

    if not isinstance(value, dict):
        return None
    return str(value.get("address") or "").split("/")[0] or None


def to_host(item, kind, base_url):
    """Turns a NetBox device or VM into the data NetPAC keeps; None if it has no name or ID."""

    if not isinstance(item, dict) or not item.get("name") or not isinstance(item.get("id"), int):
        return None
    role = item.get("role") or item.get("device_role")
    platform = item.get("platform")
    return {
        "netbox_id": f"{kind}:{item['id']}",
        "name": str(item["name"]).strip(),
        "description": str(item.get("description") or "").strip()[:1000],
        "data": {
            "kind": kind,
            "status": nested_name(item.get("status"), "value"),
            "site": nested_name(item.get("site")),
            "role": nested_name(role),
            "platform": nested_name(platform),
            "platform_slug": nested_name(platform, "slug"),
            "oob_ip": ip_address(item.get("oob_ip")),
            "primary_ip": ip_address(item.get("primary_ip")),
            "url": f"{base_url}/{KINDS[kind]}/{item['id']}/",
        },
    }


def plan_sync(existing, fetched):
    """Works out the changes of a sync.

    existing: NetPAC hosts as dicts with host_id, hostname, type, netbox_id, netbox_missing.
    fetched: hosts from to_host().
    Returns a dict with create (hosts), update ((host_id, host)), missing (host_ids), restored (count) and
    conflicts ((name, reason)).
    """

    by_netbox_id = {e["netbox_id"]: e for e in existing if e.get("netbox_id")}
    by_name = {e["hostname"].lower(): e for e in existing}
    fetched_ids = {h["netbox_id"] for h in fetched}
    plan = {"create": [], "update": [], "missing": [], "restored": 0, "conflicts": []}
    claimed, seen, updated = set(), set(), set()

    for host in fetched:
        if host["netbox_id"] in seen:
            continue
        seen.add(host["netbox_id"])
        if host["name"].lower() in RESERVED_NAMES:
            plan["conflicts"].append((host["name"], "reserved name, it would run playbooks on the NetPAC server"))
            continue
        error = validate_hostname(host["name"])
        if error:
            plan["conflicts"].append((host["name"], f"invalid hostname: {error}"))
            continue
        key = host["name"].lower()
        if key in claimed:
            plan["conflicts"].append((host["name"], "the name exists more than once in NetBox"))
            continue

        current = by_netbox_id.get(host["netbox_id"])
        holder = by_name.get(key)
        if current is None and holder is not None and holder["type"] == "netbox" and holder["netbox_id"] not in fetched_ids:
            current = holder  # recreated in NetBox with a new ID: link the existing host again
        if current is not None and holder is not None and holder is not current:
            reason = "a NetPAC host has this name" if holder["type"] != "netbox" else "another NetBox host has this name"
            plan["conflicts"].append((host["name"], reason))
            updated.add(current["host_id"])  # still in NetBox, only its new name is taken: keep it as it is
            continue
        if current is None and holder is not None:
            reason = "a NetPAC host has this name" if holder["type"] != "netbox" else "another NetBox host has this name"
            plan["conflicts"].append((host["name"], reason))
            continue

        claimed.add(key)
        if current is None:
            plan["create"].append(host)
        else:
            plan["update"].append((current["host_id"], host))
            updated.add(current["host_id"])
            plan["restored"] += 1 if current.get("netbox_missing") else 0

    plan["missing"] = [e["host_id"] for e in existing
                       if e["type"] == "netbox" and e["host_id"] not in updated and not e.get("netbox_missing")]
    return plan


def is_loopback(address):
    """True for 127.0.0.1, ::1 and other addresses of the NetPAC server itself."""

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def netbox_vars(data, platform_map):
    """Returns the Ansible variables NetBox data gives a host (connection address and network OS).

    The connection address is the OOB IP, else the primary IP; without both Ansible uses the hostname.
    """

    variables = {}
    address = next((ip for ip in (data.get("oob_ip"), data.get("primary_ip")) if ip and not is_loopback(ip)), None)
    if address:
        variables["ansible_host"] = address
    network_os = platform_map.get(data.get("platform_slug") or "")
    if network_os:
        variables["ansible_network_os"] = network_os
    return variables


def load_data(raw):
    """Returns stored NetBox data as dict (empty if missing or broken)."""

    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}
