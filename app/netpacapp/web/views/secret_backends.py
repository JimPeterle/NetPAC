"""Secret backends (HashiCorp Vault/OpenBao, Bitwarden Secrets Manager): save, test and delete (admin only)."""

import pymysql
from flask import Blueprint, flash, redirect, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.job_secrets import backend_client, load_secret_backends
from netpacapp.services.secret_backends import BACKEND_TYPES, SecretBackendError, parse_backend_form
from netpacapp.web.auth import audit, role_required
from netpacapp.web.extensions import limiter

bp = Blueprint("secret_backends", __name__)


@bp.route("/settings/secret_backends", methods=["POST"])
@login_required
@role_required("admin", tab="backends")
def save():
    """Creates or updates an external secret backend (admin only)."""

    if not encryption.is_available():
        flash("Secret backends need a valid ENCRYPTION_KEY to store their credential", "danger")
        return redirect(url_for("settings.index", tab="backends"))

    try:
        backend_id = int(request.form.get("backend_id") or 0)
    except ValueError:
        backend_id = 0

    conn = get_db()
    cur = conn.cursor()
    try:
        existing = None
        if backend_id:
            found = load_secret_backends(cur, backend_id)
            if not found:
                flash("Secret backend not found", "danger")
                return redirect(url_for("settings.index", tab="backends"))
            existing = found[0]

        data, error = parse_backend_form(request.form, existing)
        back = url_for("settings.index", tab="backends", edit_backend=backend_id) if backend_id else url_for("settings.index", tab="backends")
        if error:
            flash(error, "danger")
            return redirect(back)

        credential = encryption.encrypt(data["credential"]) if data["credential"] else existing["encrypted_credential"]
        values = (data["name"], data["url"] or None, int(data["verify_tls"]), data["ca_cert"], data["vault_mount"],
                  data["vault_namespace"], data["auth_method"], data["role_id"], credential)
        try:
            if existing:
                cur.execute("""
                    UPDATE secret_backends SET name = %s, url = %s, verify_tls = %s, ca_cert = %s, vault_mount = %s,
                           vault_namespace = %s, auth_method = %s, role_id = %s, encrypted_credential = %s,
                           last_test_at = NULL, last_test_result = NULL
                    WHERE backend_id = %s
                """, values + (backend_id,))
                action = "secret_backend.update"
            else:
                cur.execute("""
                    INSERT INTO secret_backends (name, url, verify_tls, ca_cert, vault_mount, vault_namespace,
                                                 auth_method, role_id, encrypted_credential, backend_type)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, values + (data["backend_type"],))
                action = "secret_backend.create"
            conn.commit()
        except pymysql.IntegrityError:
            conn.rollback()
            flash(f"A secret backend named '{data['name']}' already exists", "danger")
            return redirect(back)

        logger.info(f"Secret backend '{sanitize_log(data['name'])}' saved by {current_user.id}")
        audit(action, data["name"], f"{BACKEND_TYPES[data['backend_type']]}, {data['url'] or 'Bitwarden cloud'}"
              + (", credential changed" if data["credential"] else ""))
        flash(f"Secret backend '{data['name']}' saved — use Test to check the connection", "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error saving secret backend: {sanitize_log(e)}")
        flash("Error saving the secret backend", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="backends"))


@bp.route("/settings/secret_backends/test/<int:backend_id>", methods=["POST"])
@login_required
@role_required("admin", tab="backends")
@limiter.limit("20 per minute")
def test(backend_id):
    """Logs in to an external secret backend and stores the result (admin only)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        found = load_secret_backends(cur, backend_id)
        if not found:
            flash("Secret backend not found", "danger")
            return redirect(url_for("settings.index", tab="backends"))
        backend = found[0]

        client = None
        try:
            client = backend_client(backend)
            result, ok = client.test(), True
        except SecretBackendError as e:
            result, ok = str(e), False
        finally:
            if client:
                client.close()

        cur.execute("UPDATE secret_backends SET last_test_at = NOW(), last_test_result = %s WHERE backend_id = %s",
                    (("OK: " if ok else "Failed: ") + result[:240], backend_id))
        conn.commit()
        audit("secret_backend.test", backend["name"], result if ok else f"failed: {result}")
        flash(f"{backend['name']}: {result}", "success" if ok else "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="backends"))


@bp.route("/settings/secret_backends/delete/<int:backend_id>", methods=["POST"])
@login_required
@role_required("admin", tab="backends")
def delete(backend_id):
    """Deletes an external secret backend that no secret uses any more (admin only)."""

    conn = get_db()
    cur = conn.cursor()
    try:
        found = load_secret_backends(cur, backend_id)
        if not found:
            flash("Secret backend not found", "warning")
            return redirect(url_for("settings.index", tab="backends"))
        cur.execute("SELECT name FROM secrets WHERE backend_id = %s ORDER BY name", (backend_id,))
        used_by = [row[0] for row in cur.fetchall()]
        if used_by:
            flash(f"Secret backend '{found[0]['name']}' is still used by the secrets: {', '.join(used_by)}", "danger")
            return redirect(url_for("settings.index", tab="backends"))
        cur.execute("DELETE FROM secret_backends WHERE backend_id = %s", (backend_id,))
        conn.commit()
        audit("secret_backend.delete", found[0]["name"])
        flash(f"Secret backend '{found[0]['name']}' deleted", "success")
    except Exception as e:
        conn.rollback()
        logger.error(f"Error deleting secret backend: {sanitize_log(e)}")
        flash("Error deleting the secret backend", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for("settings.index", tab="backends"))
