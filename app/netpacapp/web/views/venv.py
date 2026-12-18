"""Python environment of the scripts: list, install, uninstall and update pip packages."""

import json
import os
import re

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from netpacapp.core.config import VENV_DIR
from netpacapp.core.environment import tool_env
from netpacapp.core.logs import logger, sanitize_log
from netpacapp.core.process import LIST_SECONDS, PAGE_TOOL_SECONDS, run_for_each, run_tool
from netpacapp.web.auth import audit, role_required
from netpacapp.web.messages import error_excerpt, update_messages

bp = Blueprint("venv", __name__)


PIP_INSTALL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._\-\[\],<>=!~]*\Z')

PIP_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._\-]*\Z')

VENV_PIP = os.path.join(VENV_DIR, 'bin', 'pip')


@bp.route("/venv")
@login_required
def index():
    """Lists the packages of the Python venv."""

    packages = []
    venv_exists = os.path.exists(VENV_PIP)
    
    if venv_exists:
        env = tool_env()

        result = run_tool([VENV_PIP, 'list', '--format=json'], env=env, timeout=LIST_SECONDS)
        if result.returncode == 0:
            packages = json.loads(result.stdout)

    return render_template("venv.html", packages=packages, venv_exists=venv_exists)


@bp.route("/venv/install", methods=["POST"])
@login_required
@role_required("operator")
def install():
    """Installs a package into the venv."""

    package = request.form.get("package", "").strip()
    
    if not package:
        flash("Package name required", "danger")
        return redirect(url_for("venv.index"))

    if not PIP_INSTALL_RE.match(package):
        flash("Invalid package name", "danger")
        return redirect(url_for("venv.index"))

    env = tool_env()

    result = run_tool([VENV_PIP, 'install', package], env=env)

    if result.returncode == 0:
        logger.info(f"venv package '{sanitize_log(package)}' installed by {current_user.id}")
        audit("venv.install", package)
        flash(f"Package '{package}' installed successfully", "success")
    else:
        logger.error(f"venv package '{sanitize_log(package)}' install failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to install '{package}': {error_excerpt(result.stderr)}", "danger")

    return redirect(url_for("venv.index"))


@bp.route("/venv/uninstall", methods=["POST"])
@login_required
@role_required("operator")
def uninstall():
    """Removes a package from the venv."""

    package = request.form.get("package", "").strip()

    if not package:
        flash("Package name required", "danger")
        return redirect(url_for("venv.index"))

    if not PIP_NAME_RE.match(package):
        flash("Invalid package name", "danger")
        return redirect(url_for("venv.index"))

    env = tool_env()

    result = run_tool([VENV_PIP, 'uninstall', '-y', package], env=env)

    if result.returncode == 0:
        logger.info(f"venv package '{sanitize_log(package)}' removed by {current_user.id}")
        audit("venv.uninstall", package)
        flash(f"Package '{package}' removed", "success")
    else:
        logger.error(f"venv package '{sanitize_log(package)}' removal failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to remove '{package}': {error_excerpt(result.stderr)}", "danger")

    return redirect(url_for("venv.index"))


@bp.route("/venv/update", methods=["POST"])
@login_required
@role_required("operator")
def update():
    """Updates a package in the venv."""

    package = request.form.get("package", "").strip()

    if not package:
        flash("Package name required", "danger")
        return redirect(url_for("venv.index"))

    if not PIP_NAME_RE.match(package):
        flash("Invalid package name", "danger")
        return redirect(url_for("venv.index"))

    env = tool_env()

    result = run_tool([VENV_PIP, 'install', '--upgrade', package], env=env)

    if result.returncode == 0:
        logger.info(f"venv package '{sanitize_log(package)}' updated by {current_user.id}")
        audit("venv.update", package)
        flash(f"Package '{package}' updated", "success")
    else:
        logger.error(f"venv package '{sanitize_log(package)}' update failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash(f"Failed to update '{package}': {error_excerpt(result.stderr)}", "danger")

    return redirect(url_for("venv.index"))


@bp.route("/venv/update_all", methods=["POST"])
@login_required
@role_required("operator")
def update_all():
    """Updates all outdated packages in the venv."""

    env = tool_env()

    result = run_tool([VENV_PIP, 'list', '--outdated', '--format=json'], env=env, timeout=PAGE_TOOL_SECONDS / 2)
    
    if result.returncode == 0:
        outdated = json.loads(result.stdout)
        done, failed, skipped = run_for_each([pkg['name'] for pkg in outdated],
                                             lambda name: [VENV_PIP, 'install', '--upgrade', name], env,
                                             PAGE_TOOL_SECONDS / 2)
        for name, error in failed.items():
            logger.error(f"venv package '{sanitize_log(name)}' update failed (by {current_user.id}): {sanitize_log(error)}")
        logger.info(f"venv: {len(done)} of {len(outdated)} packages updated by {current_user.id}")
        audit("venv.update_all", None, f"{len(done)} of {len(outdated)} packages")
        for text, category in update_messages("packages", done, failed, skipped):
            flash(text, category)
    else:
        logger.error(f"venv update check failed (by {current_user.id}): {sanitize_log(result.stderr)}")
        flash("Failed to check for updates", "danger")

    return redirect(url_for("venv.index"))
