"""Favicon and Apple touch icon at the paths browsers ask for."""

import os

from flask import Blueprint, current_app, send_from_directory

bp = Blueprint("icons", __name__)


@bp.route('/favicon.ico')
def favicon():
    """Serves the favicon."""

    return send_from_directory(os.path.join(current_app.root_path, 'static'),'favicon.ico', mimetype='image/vnd.microsoft.icon')


@bp.route('/apple-touch-icon.png')
@bp.route('/apple-touch-icon-precomposed.png')
def apple_touch_icon():
    """Serves the Apple touch icon."""

    return send_from_directory(current_app.static_folder, 'apple-touch-icon.png')
