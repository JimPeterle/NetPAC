"""Secrets page: credentials and SSH keys, stored in NetPAC or referenced in Vault/OpenBao or Bitwarden."""

import json

import pymysql
from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.crypto import encryption
from netpacapp.core.db import get_db
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.services.job_secrets import (SECRET_TYPES, backend_client, load_private_key, load_secret_backends,
                                            normalize_private_key, secret_backend_map)
from netpacapp.services.secret_backends import SECRET_SOURCES, SecretBackendError, clean_reference
from netpacapp.web.auth import audit, role_required
from netpacapp.web.extensions import limiter

bp = Blueprint("secrets", __name__)


def find_secret_usages(cur, secret_name):
    """Lists schedules and templates that use a secret."""

    usages = []

    cur.execute("SELECT job_id, script_name, credential FROM schedule_jobs")
    for job_id, script_name, credential in cur.fetchall():
        try:
            names = json.loads(credential).values() if credential else []
        except (ValueError, AttributeError):
            continue
        if secret_name in names:
            usages.append(f"Schedule #{job_id} ({script_name})")

    cur.execute("""
        SELECT name FROM playbook_templates
        WHERE secret_1 = %s OR secret_2 = %s OR secret_3 = %s
        ORDER BY name
    """, (secret_name, secret_name, secret_name))
    usages += [f"Template '{row[0]}'" for row in cur.fetchall()]

    return usages


def parse_secret_form(form, existing=None, backends=None):
    """Returns (data, error) for the secret form; existing holds the stored secret when editing,
    backends the external secret backends ({backend_id: backend})."""

    secret_type = form.get("secret_type", "password")
    source = form.get("source") or "local"
    name = form.get("name", "").strip()
    username = form.get("username", "").strip()
    description = form.get("description", "").strip()
    value = normalize_private_key(form.get("private_key", "")) if secret_type == "ssh_key" and form.get("private_key", "").strip() \
        else (form.get("password", "") if secret_type != "ssh_key" else "")
    passphrase = form.get("passphrase", "") if secret_type == "ssh_key" else ""

    if secret_type not in SECRET_TYPES:
        return None, "Invalid secret type"
    if not name or len(name) > 100:
        return None, "Name is required (max. 100 characters)"
    if secret_type == "vault_password":
        username = ""
    elif not username:
        return None, "Username is required"
    if len(username) > 100:
        return None, "Username is too long (max. 100 characters)"
    if source not in SECRET_SOURCES:
        return None, "Invalid source"

    if source != "local":
        try:
            backend_id = int(form.get("backend_id") or 0)
        except ValueError:
            backend_id = 0
        backend = (backends or {}).get(backend_id)
        if not backend or backend["backend_type"] != source:
            return None, f"Please select a {SECRET_SOURCES[source]} backend"
        try:
            reference = clean_reference(source, form.get("reference"))
            passphrase_ref = (form.get("passphrase_reference") or "").strip() if secret_type == "ssh_key" else ""
            passphrase_ref = clean_reference(source, passphrase_ref) if passphrase_ref else None
        except SecretBackendError as e:
            return None, str(e)
        return {"name": name, "secret_type": secret_type, "username": username, "description": description,
                "source": source, "backend_id": backend_id, "reference": reference,
                "passphrase_reference": passphrase_ref, "value": None, "passphrase": None,
                "passphrase_changed": True}, None

    type_changed = existing is not None and existing["secret_type"] != secret_type
    was_external = existing is not None and (existing.get("source") or "local") != "local"
    if not value and (existing is None or type_changed or was_external):
        return None, "Please enter the private key" if secret_type == "ssh_key" else "Please enter the password"

    data = {"name": name, "secret_type": secret_type, "username": username, "description": description,
            "source": "local", "backend_id": None, "reference": None, "passphrase_reference": None,
            "value": value or None, "passphrase": None, "passphrase_changed": was_external}

    if secret_type == "ssh_key":
        if value:
            key_text, key_passphrase = value, passphrase or None
            data["passphrase"], data["passphrase_changed"] = key_passphrase, True
        else:
            key_text = encryption.decrypt(existing["encrypted_password"])
            if passphrase:
                key_passphrase = passphrase
                data["passphrase"], data["passphrase_changed"] = passphrase, True
            else:
                key_passphrase = encryption.decrypt(existing["encrypted_passphrase"]) if existing["encrypted_passphrase"] else None
        try:
            load_private_key(key_text, key_passphrase)
        except ValueError as e:
            return None, str(e)
    elif existing is not None and existing["secret_type"] == "ssh_key":
        data["passphrase_changed"] = True
    return data, None


@bp.route("/secrets")
@login_required
def index():
    """Lists all secrets (without passwords)."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("dashboard.index"))
    
    conn = get_db()
    cur = conn.cursor()
    
    try:
        sql_query = """SELECT s.id, s.name, s.username, s.description, s.created_at, s.secret_type, s.source, b.name
                       FROM secrets s LEFT JOIN secret_backends b ON b.backend_id = s.backend_id
                       ORDER BY s.created_at DESC"""
        cur.execute(sql_query)
        all_secrets = cur.fetchall()
        
        secrets_list = []
        for row in all_secrets:
            secrets_list.append({
                'id': row[0],
                'name': row[1],
                'username': row[2],
                'description': row[3],
                'created_at': row[4],
                'secret_type': row[5],
                'source': row[6] or 'local',
                'backend_name': row[7]
            })
        
        return render_template("secrets.html", secrets=secrets_list)
        
    except Exception as e:
        logger.error(f"Error loading secrets: {e}")
        flash("Error loading secrets", "danger")
        return redirect(url_for("dashboard.index"))
    finally:
        cur.close()
        conn.close()


def secret_source_note(data, backends):
    """Returns ', from <backend>' for the audit log of an external secret."""

    if data["source"] == "local":
        return ""
    backend = backends.get(data["backend_id"])
    return f", from {backend['name'] if backend else data['source']} ({data['reference']})"


@bp.route("/secrets/test_reference", methods=["POST"])
@login_required
@role_required("operator", json=True)
@limiter.limit("20 per minute")
def test_reference():
    """Reads a reference from an external backend and tells only whether it worked and how long the value is."""

    try:
        backend_id = int(request.form.get("backend_id") or 0)
    except ValueError:
        backend_id = 0
    conn = get_db()
    cur = conn.cursor()
    try:
        backends = load_secret_backends(cur, backend_id) if backend_id else []
    finally:
        cur.close()
        conn.close()
    if not backends:
        return jsonify({"success": False, "message": "Please select a secret backend"})
    backend = backends[0]

    client = None
    try:
        reference = clean_reference(backend["backend_type"], request.form.get("reference"))
        client = backend_client(backend)
        value = client.fetch(reference)
    except SecretBackendError as e:
        audit("secret.test_reference", backend["name"], f"failed: {request.form.get('reference', '')[:200]}")
        return jsonify({"success": False, "message": str(e)})
    finally:
        if client:
            client.close()
    audit("secret.test_reference", backend["name"], reference)
    return jsonify({"success": True, "message": f"Read OK — the value has {len(value)} characters"})


@bp.route("/secrets/create", methods=["GET", "POST"])
@login_required
@role_required("operator")
def create():
    """Creates a secret."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("secrets.index"))
    
    backends = secret_backend_map()
    if request.method == "POST":
        data, error = parse_secret_form(request.form, backends=backends)
        if error:
            flash(error, "danger")
            return render_template("create_secret.html", backends=list(backends.values()), form=request.form)
        name = data["name"]

        conn = get_db()
        cur = conn.cursor()

        try:
            cur.execute("""
                INSERT INTO secrets (name, secret_type, source, backend_id, reference, passphrase_reference, username,
                                     encrypted_password, encrypted_passphrase, description)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (name, data["secret_type"], data["source"], data["backend_id"], data["reference"],
                  data["passphrase_reference"], data["username"],
                  encryption.encrypt(data["value"]) if data["value"] else None,
                  encryption.encrypt(data["passphrase"]) if data["passphrase"] else None, data["description"]))
            conn.commit()

            logger.info(f"Secret '{sanitize_log(name)}' ({sanitize_log(data['secret_type'])}) created by {current_user.id}")
            audit("secret.create", name, SECRET_TYPES[data["secret_type"]] + secret_source_note(data, backends))
            flash(f"Secret '{name}' successfully created!", "success")
            return redirect(url_for("secrets.index"))

        except pymysql.IntegrityError:
            flash(f"A secret named '{name}' already exists", "danger")
            return redirect(url_for("secrets.create"))
        except Exception as e:
            conn.rollback()
            logger.error(f"Error creating secret: {e}")
            flash("Error creating secret", "danger")
            return redirect(url_for("secrets.create"))
        finally:
            cur.close()
            conn.close()

    return render_template("create_secret.html", backends=list(backends.values()), form={})


@bp.route("/secrets/edit/<int:secret_id>", methods=["GET", "POST"])
@login_required
@role_required("operator")
def edit(secret_id):
    """Updates a secret (password only if a new one is entered)."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("secrets.index"))
    
    conn = get_db()
    cur = conn.cursor()
    
    try:

        cur.execute("""
            SELECT id, name, username, description, secret_type, encrypted_password, encrypted_passphrase,
                   source, backend_id, reference, passphrase_reference
            FROM secrets WHERE id = %s
        """, (secret_id,))
        row = cur.fetchone()
        
        if not row:
            flash("Secret not found", "danger")
            return redirect(url_for("secrets.index"))
        
        secret = {
            'id': row[0],
            'name': row[1],
            'username': row[2],
            'description': row[3],
            'secret_type': row[4],
            'has_passphrase': bool(row[6]),
            'source': row[7] or 'local',
            'backend_id': row[8],
            'reference': row[9] or '',
            'passphrase_reference': row[10] or ''
        }
        stored = {"secret_type": row[4], "encrypted_password": row[5], "encrypted_passphrase": row[6],
                  "source": secret["source"]}
        backends = {b["backend_id"]: b for b in load_secret_backends(cur)}

        if request.method == "POST":
            data, error = parse_secret_form(request.form, stored, backends)
            if error:
                flash(error, "danger")
                return render_template("edit_secret.html", secret=secret, backends=list(backends.values()))
            name, new_password = data["name"], data["value"]

            try:
                fields = ["name = %s", "secret_type = %s", "username = %s", "description = %s", "source = %s",
                          "backend_id = %s", "reference = %s", "passphrase_reference = %s"]
                values = [name, data["secret_type"], data["username"], data["description"], data["source"],
                          data["backend_id"], data["reference"], data["passphrase_reference"]]
                if data["source"] != "local":
                    fields.append("encrypted_password = NULL")
                elif new_password:
                    fields.append("encrypted_password = %s")
                    values.append(encryption.encrypt(new_password))
                if data["passphrase_changed"]:
                    fields.append("encrypted_passphrase = %s")
                    values.append(encryption.encrypt(data["passphrase"]) if data["passphrase"] else None)
                cur.execute(f"UPDATE secrets SET {', '.join(fields)} WHERE id = %s", values + [secret_id])

                conn.commit()
                logger.info(f"Secret '{sanitize_log(name)}' (ID: {sanitize_log(secret_id)}) updated by {current_user.id}")
                audit("secret.update", name, f"{SECRET_TYPES[data['secret_type']]}" + secret_source_note(data, backends)
                      + (", value changed" if new_password else ""))
                flash(f"Secret '{name}' has been updated", "success")

                if name != secret['name']:
                    usages = find_secret_usages(cur, secret['name'])
                    if usages:
                        flash(f"The old name '{secret['name']}' is still used by: {', '.join(usages)}. "
                              f"These jobs will fail until they are updated to '{name}'.", "warning")

                return redirect(url_for("secrets.index"))
                
            except pymysql.IntegrityError:
                flash(f"A secret named '{name}' already exists", "danger")
            except Exception as e:
                conn.rollback()
                logger.error(f"Error updating secret {sanitize_log(secret_id)}: {sanitize_log(e)}")
                flash("Error updating secret", "danger")
        
        return render_template("edit_secret.html", secret=secret, backends=list(backends.values()))
        
    except Exception as e:
        logger.error(f"Error loading secret {sanitize_log(secret_id)}: {sanitize_log(e)}")
        flash("Error loading secret", "danger")
        return redirect(url_for("secrets.index"))
    finally:
        cur.close()
        conn.close()


@bp.route("/secrets/delete/<int:secret_id>", methods=["POST"])
@login_required
@role_required("operator")
def delete(secret_id):
    """Deletes a secret."""

    if not encryption.is_available():
        flash("The Secrets feature is not available. ENCRYPTION_KEY is missing or invalid.", "danger")
        return redirect(url_for("secrets.index"))
    
    conn = get_db()
    cur = conn.cursor()
    
    try:

        sql_select = "SELECT name FROM secrets WHERE id = %s"
        cur.execute(sql_select, (secret_id,))
        row = cur.fetchone()
        
        if not row:
            flash("Secret not found", "warning")
            return redirect(url_for("secrets.index"))
        
        secret_name = row[0]

        sql_delete = "DELETE FROM secrets WHERE id = %s"
        cur.execute(sql_delete, (secret_id,))
        conn.commit()
        
        logger.info(f"Secret '{sanitize_log(secret_name)}' (ID: {sanitize_log(secret_id)}) deleted by {current_user.id}")
        audit("secret.delete", secret_name)
        flash(f"Secret '{secret_name}' was deleted", "success")

        usages = find_secret_usages(cur, secret_name)
        if usages:
            flash(f"The deleted secret '{secret_name}' is still used by: {', '.join(usages)}. "
                  f"These jobs will fail until another secret is selected.", "warning")
        
    except Exception as e:
        conn.rollback()
        logger.error(f"Error deleting secret {sanitize_log(secret_id)}: {sanitize_log(e)}")
        flash("Error deleting the secret", "danger")
    finally:
        cur.close()
        conn.close()
    
    return redirect(url_for("secrets.index"))
