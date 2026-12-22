"""Template filters and helpers: version, cache-busted static files, local frontend libraries, roles and limits."""

import hashlib
import json
import os

from flask import has_request_context, request, url_for
from flask_login import current_user

from netpacapp.core.config import APP_DIR, APP_VERSION
from netpacapp.core.logs import logger
from netpacapp.core.redaction import hide_sensitive
from netpacapp.core.roles import ROLE_LABELS
from netpacapp.core.validation import MAX_FORKS, MAX_SCRIPT_VARS, MAX_USERNAME_LENGTH

STATIC_DIR = os.path.join(APP_DIR, "static")


# --------------------
#   Local frontend libraries (static/vendor, see update_vendor.py)
# --------------------
def load_vendor_manifest():
    """Loads the list of local frontend libraries from static/vendor/manifest.json."""

    try:
        with open(os.path.join(STATIC_DIR, "vendor", "manifest.json"), "r", encoding="utf-8") as f:
            return {name: lib for name, lib in json.load(f).items() if not name.startswith("_")}
    except Exception as e:
        logger.error(f"Could not load static/vendor/manifest.json: {e}")
        return {}

VENDOR_LIBS = load_vendor_manifest()


_static_hashes = {}

def static_file_hash(filename):
    """Returns a short content hash of a static file for cache busting."""

    if filename not in _static_hashes:
        try:
            with open(os.path.join(STATIC_DIR, filename), "rb") as f:
                _static_hashes[filename] = hashlib.sha256(f.read()).hexdigest()[:10]
        except OSError as e:
            logger.error(f"Could not hash static file {filename}: {e}")
            _static_hashes[filename] = APP_VERSION
    return _static_hashes[filename]


DESIGN_COOKIE = "netpac_design"


def new_design():
    """True unless this browser switched back to the old design with /design/old (see web/views/design.py)."""

    return has_request_context() and request.cookies.get(DESIGN_COOKIE) != "old"


def inject_app_info():
    """Provides version, static_file() and limits to all templates."""

    def static_file(filename):
        """Returns the URL of a static file with its cache-busting hash."""

        return url_for("static", filename=filename, v=static_file_hash(filename))
    def can(role):
        """True if the logged-in user has at least the given role."""

        return current_user.is_authenticated and current_user.has_role(role)

    return {"app_version": APP_VERSION, "static_file": static_file, "can": can, "new_design": new_design(), "role_labels": ROLE_LABELS,
            "max_script_vars": MAX_SCRIPT_VARS, "max_username_length": MAX_USERNAME_LENGTH, "max_forks": MAX_FORKS}


def filesize_filter(size):
    """Formats a byte count as B, KB or MB."""

    if size is None:
        return ""
    for unit in ("B", "KB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} MB"


def inject_vendor():
    """Provides vendor() to all templates."""

    def vendor(name, key):
        """Returns the URL of a file from a local frontend library."""

        lib = VENDOR_LIBS.get(name)
        if not lib or key not in lib.get("files", {}):
            logger.error(f"Unknown vendor file: {name}/{key}")
            return ""
        return url_for("static", filename=f"vendor/{name}-{lib['version']}/{lib['files'][key]}")
    return {"vendor": vendor}


def init_templating(app):
    """Registers the template filters and context processors."""

    app.jinja_env.filters['fromjson'] = json.loads
    app.context_processor(inject_app_info)
    app.add_template_filter(hide_sensitive, "hide_sensitive")
    app.add_template_filter(filesize_filter, "filesize")
    app.context_processor(inject_vendor)
