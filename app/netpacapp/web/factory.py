"""Builds the Flask application: configuration, extensions, templates and proxy handling."""

from datetime import timedelta

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from netpacapp.core.config import APP_DIR, flask_key
from netpacapp.web.extensions import bcrypt, csrf, limiter, login_manager
from netpacapp.web.templating import init_templating


def create_app():
    """Returns the configured Flask app with all routes; netpac.py runs the migrations and the scheduler."""

    # root_path: templates/ and static/ are in app/
    app = Flask("netpac", root_path=APP_DIR)
    app.secret_key = flask_key
    app.config['ENV'] = 'production'
    app.config['DEBUG'] = False
    app.config['TESTING'] = False
    app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SECURE'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

    bcrypt.init_app(app)
    init_templating(app)
    csrf.init_app(app)
    # nginx in front: one proxy sets X-Forwarded-For and X-Forwarded-Proto
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0, x_prefix=0)
    limiter.init_app(app)
    login_manager.init_app(app)
    register_blueprints(app)
    return app


def register_blueprints(app):
    """Adds the user loader, one blueprint per area (netpacapp/web/views), the error page and the request checks."""

    # imported here, after the extensions are set up
    from netpacapp.web.auth import load_user
    from netpacapp.web.hooks import init_hooks
    from netpacapp.web.views import (ansible_collections, api, api_jobs, audit_log, backup, dashboard, design, groups, health,
                                     history, hosts, icons, job_templates, login, metrics, notifications, playbooks, schedule,
                                     scripts, secret_backends, secrets, settings, ssl_cert, users, venv, workflows)

    login_manager.user_loader(load_user)

    for module in (ansible_collections, api, api_jobs, audit_log, backup, dashboard, design, groups, health, history, hosts,
                   icons, job_templates, login, metrics, notifications, playbooks, schedule, scripts, secret_backends,
                   secrets, settings, ssl_cert, users, venv, workflows):
        app.register_blueprint(module.bp)
    init_hooks(app)
