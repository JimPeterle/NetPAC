"""Prometheus metrics endpoint and its settings (turn on/off, token, Grafana and alert downloads)."""

import os
import time

from flask import Blueprint, abort, flash, make_response, redirect, request, send_from_directory, session, url_for
from flask_login import login_required

from netpacapp.core.config import BASE_DIR
from netpacapp.core.db import delete_app_setting, get_app_setting, set_app_setting
from netpacapp.core.logs import logger
from netpacapp.services.metrics import (METRICS_CACHE_SECONDS, METRICS_ENABLED_SETTING, METRICS_TOKEN_SETTING, new_metrics_token,
                     metrics_token_valid, render as render_metrics)
from netpacapp.services.monitoring import collect_metrics
from netpacapp.web.auth import audit, role_required
from netpacapp.web.extensions import get_real_ip, limiter

bp = Blueprint("metrics", __name__)


_metrics_cache = {"at": 0.0, "text": None}

MONITORING_DIR = os.path.join(BASE_DIR, "monitoring")

MONITORING_FILES = {"dashboard": ("grafana", "netpac-dashboard.json"),
                    "alerts": ("prometheus", "netpac-alerts.yml")}


@bp.route("/metrics")
@limiter.limit("60 per minute")
def scrape():
    """Prometheus metrics; needs the metrics token as Bearer token and is off until an admin turns it on."""

    try:
        enabled = get_app_setting(METRICS_ENABLED_SETTING) == "1"
        token_hash = get_app_setting(METRICS_TOKEN_SETTING)
    except Exception as e:
        logger.error(f"Metrics settings can't be read: {e}")
        return make_response("NetPAC database not reachable\n", 503, {"Content-Type": "text/plain; charset=utf-8"})
    if not enabled:
        abort(404)
    if not metrics_token_valid(request.headers.get("Authorization"), token_hash):
        logger.warning(f"Metrics request with missing or wrong token from {get_real_ip()}")
        return make_response("Unauthorized\n", 401, {"WWW-Authenticate": 'Bearer realm="netpac-metrics"',
                                                     "Content-Type": "text/plain; charset=utf-8"})

    now = time.time()
    if _metrics_cache["text"] is None or now - _metrics_cache["at"] >= METRICS_CACHE_SECONDS:
        _metrics_cache["text"] = render_metrics(collect_metrics())
        _metrics_cache["at"] = now
    return make_response(_metrics_cache["text"], 200, {"Content-Type": "text/plain; version=0.0.4; charset=utf-8",
                                                       "Cache-Control": "no-store"})


@bp.route("/settings/metrics", methods=["POST"])
@login_required
@role_required("admin", tab="metrics")
def save_settings():
    """Turns the metrics endpoint on or off (admin only)."""

    enabled = bool(request.form.get("metrics_enabled"))
    try:
        set_app_setting(METRICS_ENABLED_SETTING, "1" if enabled else "0")
        audit("settings.metrics", details="enabled" if enabled else "disabled")
        flash("Metrics endpoint " + ("enabled" if enabled else "disabled"), "success")
    except Exception as e:
        logger.error(f"Error saving metrics settings: {e}")
        flash("Error saving the metrics settings", "danger")
    return redirect(url_for("settings.index", tab="metrics"))


@bp.route("/settings/metrics/token", methods=["POST"])
@login_required
@role_required("admin", tab="metrics")
def create_token():
    """Creates a new metrics token; the old one stops working (admin only)."""

    token, token_hash = new_metrics_token()
    try:
        set_app_setting(METRICS_TOKEN_SETTING, token_hash)
        session["new_metrics_token"] = token
        audit("settings.metrics_token", details="new token created")
        flash("New metrics token created — copy it now, it is shown only once", "success")
    except Exception as e:
        logger.error(f"Error creating metrics token: {e}")
        flash("Error creating the metrics token", "danger")
    return redirect(url_for("settings.index", tab="metrics"))


@bp.route("/settings/metrics/token/delete", methods=["POST"])
@login_required
@role_required("admin", tab="metrics")
def delete_token():
    """Deletes the metrics token without creating a new one (admin only)."""

    try:
        deleted = delete_app_setting(METRICS_TOKEN_SETTING)
        session.pop("new_metrics_token", None)
        if deleted:
            audit("settings.metrics_token", details="token deleted")
            flash("Metrics token deleted — it no longer works", "success")
        else:
            flash("There is no metrics token to delete", "warning")
    except Exception as e:
        logger.error(f"Error deleting metrics token: {e}")
        flash("Error deleting the metrics token", "danger")
    return redirect(url_for("settings.index", tab="metrics"))


@bp.route("/settings/metrics/download/<kind>")
@login_required
@role_required("admin", tab="metrics")
def download(kind):
    """Downloads the Grafana dashboard or the Prometheus alert rules (admin only)."""

    if kind not in MONITORING_FILES:
        abort(404)
    folder, filename = MONITORING_FILES[kind]
    return send_from_directory(os.path.join(MONITORING_DIR, folder), filename, as_attachment=True)
