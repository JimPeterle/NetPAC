"""Ansible collections: list, install, uninstall and update."""

import glob
import json
import os
import pwd
import re
import shutil

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.environment import ANSIBLE_GALAXY, tool_env
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.process import LIST_SECONDS, PAGE_TOOL_SECONDS, run_for_each, run_tool
from netpacapp.web.auth import audit, role_required
from netpacapp.web.messages import error_excerpt, update_messages

bp = Blueprint("collections", __name__)


COLLECTION_INSTALL_RE = re.compile(r'^[A-Za-z0-9_]+\.[A-Za-z0-9_]+(:[A-Za-z0-9._<>=!*,\-]+)?\Z')

COLLECTION_NAME_RE = re.compile(r'^[A-Za-z0-9_]+\.[A-Za-z0-9_]+\Z')


@bp.route("/ansible_collections")
@login_required
def index():
    """Lists installed Ansible collections."""

    collections = []
    system_collections = []

    try:
        result = run_tool(ANSIBLE_GALAXY, ['collection', 'list', '--format', 'json'], env=tool_env(), timeout=LIST_SECONDS)
    except FileNotFoundError:
        logger.error(f"ansible-galaxy not found ({ANSIBLE_GALAXY})")
        flash("ansible-galaxy was not found — is Ansible installed?", "danger")
        result = None

    if result and result.returncode == 0:
        try:
            raw = json.loads(result.stdout)
            for path, cols in raw.items():
                target_list = collections if '.ansible/collections' in path else system_collections
                for name, info in cols.items():
                    target_list.append({
                        'name': name,
                        'version': info.get('version', 'unknown'),
                        'path': path
                    })
            collections = sorted(collections, key=lambda x: x['name'])
            system_collections = sorted(system_collections, key=lambda x: x['name'])
        except Exception as e:
            logger.error(f"Failed to parse collection list: {e}")

    return render_template(
        "ansible_collections.html",
        collections=collections,
        system_collections=system_collections
    )


@bp.route("/ansible_collections/install", methods=["POST"])
@login_required
@role_required("operator")
def install():
    """Installs an Ansible collection."""

    collection = request.form.get("collection", "").strip()

    if not collection:
        flash("Collection name required", "danger")
        return redirect(url_for("collections.index"))

    if not COLLECTION_INSTALL_RE.match(collection):
        flash("Invalid collection name (expected namespace.name, optionally namespace.name:version)", "danger")
        return redirect(url_for("collections.index"))

    result = run_tool(ANSIBLE_GALAXY, ['collection', 'install', collection], env=tool_env())

    if result.returncode == 0:
        logger.info(f"Ansible collection '{sanitize_log(collection)}' installed by {current_user.id}")
        audit("collection.install", collection)
        flash(f"Collection '{collection}' installed", "success")
    else:
        logger.error(f"Ansible collection '{sanitize_log(collection)}' install failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to install '{collection}': {error_excerpt(result.stderr)}", "danger")

    return redirect(url_for("collections.index"))


@bp.route("/ansible_collections/uninstall", methods=["POST"])
@login_required
@role_required("operator")
def uninstall():
    """Removes a user-installed Ansible collection."""

    collection = request.form.get("collection", "").strip()

    if not collection:
        flash("Collection name required", "danger")
        return redirect(url_for("collections.index"))
    
    if not COLLECTION_NAME_RE.match(collection):
        flash("Invalid collection name (expected namespace.name)", "danger")
        return redirect(url_for("collections.index"))

    namespace, _, name = collection.partition('.')
    removed = False

    collection_roots = (glob.glob('/root/.ansible/collections/ansible_collections')
                        + glob.glob('/home/*/.ansible/collections/ansible_collections'))
    for root in collection_roots:
        root = os.path.realpath(root)
        path = os.path.realpath(os.path.join(root, namespace, name))
        # Stay inside the collection folder; a symlink would resolve to another path and is skipped
        if path.startswith(root + os.sep):
            if path == os.path.join(root, namespace, name) and os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
                removed = True

    if removed:
        logger.info(f"Ansible collection '{sanitize_log(collection)}' removed by {current_user.id}")
        audit("collection.uninstall", collection)
        flash(f"Collection '{collection}' removed", "success")
    else:
        flash(f"Collection '{collection}' not found in user-installed collections (may be a system package)", "danger")

    return redirect(url_for("collections.index"))


@bp.route("/ansible_collections/update", methods=["POST"])
@login_required
@role_required("operator")
def update():
    """Updates an Ansible collection."""

    collection = request.form.get("collection", "").strip()

    if not COLLECTION_NAME_RE.match(collection):
        flash("Invalid collection name (expected namespace.name)", "danger")
        return redirect(url_for("collections.index"))

    netpac_home = pwd.getpwuid(os.getuid()).pw_dir
    env = tool_env(ANSIBLE_COLLECTIONS_PATH=f'{netpac_home}/.ansible/collections:/usr/lib/python3/dist-packages/ansible_collections')

    result = run_tool(ANSIBLE_GALAXY, ['collection', 'install', collection, '--upgrade'], env=env)

    if result.returncode == 0:
        logger.info(f"Ansible collection '{sanitize_log(collection)}' updated by {current_user.id}")
        audit("collection.update", collection)
        flash(f"Collection '{collection}' updated", "success")
    else:
        logger.error(f"Ansible collection '{sanitize_log(collection)}' update failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to update '{collection}': {error_excerpt(result.stderr)}", "danger")

    return redirect(url_for("collections.index"))


@bp.route("/ansible_collections/update_all", methods=["POST"])
@login_required
@role_required("operator")
def update_all():
    """Updates all user-installed Ansible collections."""

    result = run_tool(ANSIBLE_GALAXY, ['collection', 'list', '--format', 'json'], env=tool_env(), timeout=LIST_SECONDS)

    if result.returncode == 0:
        try:
            raw = json.loads(result.stdout)
            names = [name for path, cols in raw.items() if '.ansible/collections' in path for name in cols]
            done, failed, skipped = run_for_each(names, ANSIBLE_GALAXY, lambda name: ['collection', 'install', name, '--upgrade'],
                                                 tool_env(), PAGE_TOOL_SECONDS - LIST_SECONDS)
            for name, error in failed.items():
                logger.error(f"Ansible collection '{sanitize_log(name)}' update failed (by {current_user.id}): {sanitize_log(error)}")
            logger.info(f"Ansible: {len(done)} of {len(names)} collections updated by {current_user.id}")
            audit("collection.update_all", None, f"{len(done)} of {len(names)} collections")
            for text, category in update_messages("collections", done, failed, skipped):
                flash(text, category)
        except Exception as e:
            logger.error(f"Ansible collection update failed (by {current_user.id}): {e}")
            flash(f"Failed to update collections: {e}", "danger")
    else:
        flash("Failed to list collections", "danger")

    return redirect(url_for("collections.index"))
