"""Static checks on the routes (netpac.py and the blueprints): every route is protected unless it is meant to be public."""

import pytest

from route_scan import find_routes

# Routes without login: login steps, icons and the Prometheus metrics (with their own token)
PUBLIC_ROUTES = {"auth.login", "auth.totp_setup", "auth.totp_verify", "auth.totp_abort", "icons.favicon",
                 "icons.apple_touch_icon", "metrics.scrape"}

# POST routes every logged-in user may use (own password, own settings, logout)
POST_WITHOUT_ROLE = {"auth.login", "auth.totp_setup", "auth.totp_verify", "auth.totp_abort", "settings.index",
                     "users.change_password", "auth.logout"}

# The API may only touch hosts and groups
API_PATH_PREFIXES = ("/api/v1/hosts", "/api/v1/groups")


ROUTES = [(r["endpoint"], r["paths"], r["decorators"], r["methods"]) for r in find_routes()]
API_ROUTES = [r for r in ROUTES if any(p.startswith("/api/") for p in r[1])]
WEB_ROUTES = [r for r in ROUTES if r not in API_ROUTES]


def test_routes_were_found():
    assert len(WEB_ROUTES) > 50
    assert len(API_ROUTES) >= 10


@pytest.mark.parametrize("name, decorators", [(n, d) for n, _, d, _ in WEB_ROUTES if n not in PUBLIC_ROUTES])
def test_route_needs_login(name, decorators):
    assert "login_required" in decorators


@pytest.mark.parametrize("name, decorators", [(n, d) for n, _, d, m in WEB_ROUTES if "POST" in m and n not in POST_WITHOUT_ROLE])
def test_post_route_checks_role(name, decorators):
    assert "role_required" in decorators


@pytest.mark.parametrize("name, paths, decorators", [(n, p, d) for n, p, d, _ in API_ROUTES])
def test_api_route_needs_token(name, paths, decorators):
    assert "api_token_required" in decorators
    # Tokens replace the session, so the CSRF check (for browser forms) is off; nothing may rely on a login
    assert "csrf.exempt" in decorators and "login_required" not in decorators


@pytest.mark.parametrize("name, paths", [(n, p) for n, p, _, _ in API_ROUTES])
def test_api_only_touches_hosts_and_groups(name, paths):
    assert all(p.startswith(API_PATH_PREFIXES) for p in paths)
