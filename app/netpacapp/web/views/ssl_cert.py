"""Upload of the TLS certificate and key for nginx (admin only)."""

import os
import shutil

from flask import Blueprint, flash, redirect, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.config import IN_DOCKER, SSL_CERT_DIR
from netpacapp.core.logs import logger
from netpacapp.web.auth import audit, role_required

bp = Blueprint("ssl", __name__)


@bp.route("/settings/ssl/upload", methods=["POST"])
@login_required
@role_required("admin", tab="ssl")
def upload():
    """Replaces the TLS certificate and key (admin only)."""

    cert_file = request.files.get('cert_file')
    key_file = request.files.get('key_file')

    if not cert_file or not key_file or cert_file.filename == '' or key_file.filename == '':
        flash("Both certificate and key file are required", "danger")
        return redirect(url_for("settings.index", tab="ssl"))

    cert_data = cert_file.read()
    key_data = key_file.read()

    try:
        from cryptography.x509 import load_pem_x509_certificate
        from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding, PublicFormat
        cert = load_pem_x509_certificate(cert_data)
        key = load_pem_private_key(key_data, password=None)
    except Exception as e:
        flash(f"Invalid certificate or key file: {e}", "danger")
        return redirect(url_for("settings.index", tab="ssl"))

    cert_pub = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    key_pub = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if cert_pub != key_pub:
        flash("The private key does not belong to this certificate — nothing was changed", "danger")
        return redirect(url_for("settings.index", tab="ssl"))

    os.makedirs(SSL_CERT_DIR, exist_ok=True)

    cert_path = os.path.join(SSL_CERT_DIR, "netpac.crt")
    key_path = os.path.join(SSL_CERT_DIR, "netpac.key")

    if os.path.exists(cert_path):
        shutil.copy2(cert_path, cert_path + ".bak")
    if os.path.exists(key_path):
        shutil.copy2(key_path, key_path + ".bak")

    try:
        with open(cert_path, "wb") as f:
            f.write(cert_data)
        # 0640 on purpose: nginx reads the key through the group, nobody else can
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "wb") as f:
            f.write(key_data)
        os.chmod(key_path, 0o640)

        logger.info(f"SSL certificate updated by {current_user.id}")
        audit("ssl.upload")
        flash("Certificate uploaded successfully. Reload nginx to apply: "
              + ("docker compose restart nginx" if IN_DOCKER else "sudo systemctl reload nginx"), "success")

    except Exception as e:
        logger.error(f"SSL upload error: {e}")
        flash(f"Error saving certificate: {str(e)}", "danger")

    return redirect(url_for("settings.index", tab="ssl"))
