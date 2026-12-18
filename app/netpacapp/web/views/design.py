"""Preview of the new design: /design/new switches it on in this browser, /design/old switches it off.

No page links to it. To remove the preview, delete this file, static/design-new.css, templates/_design.html and
tests/test_design.py, the lines {% include '_design.html' %} in templates/, "design" in web/factory.py and
test_hidden_switch_of_the_new_design in tests/test_pages.py.
"""

from flask import Blueprint, abort, redirect, url_for
from flask_login import login_required

bp = Blueprint("design", __name__)

DESIGN_COOKIE = "netpac_design"
DESIGN_COOKIE_SECONDS = 180 * 24 * 3600


@bp.route("/design/<name>")
@login_required
def switch(name):
    """Switches the design of this browser and opens the dashboard."""

    if name not in ("new", "old"):
        abort(404)
    response = redirect(url_for("dashboard.index"))
    if name == "new":
        response.set_cookie(DESIGN_COOKIE, "new", max_age=DESIGN_COOKIE_SECONDS, secure=True, httponly=True, samesite="Lax")
    else:
        response.delete_cookie(DESIGN_COOKIE, secure=True, httponly=True, samesite="Lax")
    return response
