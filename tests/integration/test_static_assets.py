"""UI-P01 — static assets and the design-system contract.

These tests exercise the **real** Flask app (``create_app``) so they assert what a
browser would actually be served, not what a file on disk looks like. They are the
safety net the design-system change rests on: the re-skin must add nothing that
leaves the origin, must not weaken the CSP, must keep every asset reachable, and must
keep ``[hidden]`` meaning hidden (a past bug put the modal on screen at load).

No new dependency is used; the WSGI test client is Flask's own.
"""

from __future__ import annotations

import mimetypes
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

PASSWORD = "Seed-Password-12345"
REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC = REPO_ROOT / "src" / "sentrypi" / "web" / "static"
CSS_DIR = STATIC / "css"

# The token block the design system is required to define (UI-P01 §5).
REQUIRED_TOKENS = {
    "--bg-void", "--bg-rail", "--bg-panel", "--bg-elevated",
    "--text-primary", "--text-supporting", "--text-tertiary",
    "--accent-brass", "--accent-reason", "--on-accent",
    "--status-ok", "--status-warn", "--status-crit", "--status-crit-text", "--status-info",
    "--border-subtle", "--border-control",
    "--space-1", "--space-2", "--space-3", "--space-4",
    "--space-6", "--space-8", "--space-12", "--space-16",
    "--radius-control", "--radius-card", "--radius-overlay", "--radius-pill",
    "--shadow-overlay",
    "--motion-fast", "--motion-base", "--motion-exit", "--ease-out",
    "--bp-sm", "--bp-md", "--bp-lg", "--bp-xl",
    "--z-sticky", "--z-drawer", "--z-modal", "--z-toast",
    "--font-body", "--font-display", "--font-mono",
}

# Every stylesheet that must draw its colours from tokens.css.
STYLESHEETS = ("base.css", "components.css", "landing.css")

HEX = re.compile(r"#[0-9A-Fa-f]{3,8}\b")
LOCAL_REF = re.compile(r"""(?:href|src)=["'](/[^"']+)["']""")
ABSOLUTE_URL = re.compile("https?://[^\\s\"'()<>]+")
# The SVG namespace is not a network request; it is required by the format.
URL_ALLOWED = {"http://www.w3.org/2000/svg"}


@pytest.fixture
def client(settings):
    from sentrypi.app import create_app

    app = create_app(
        settings, simulate=True, scenario=None, notify=False, initial_password=PASSWORD
    )
    return app.test_client()


@pytest.fixture
def index_html() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# 1. every referenced asset is served with a sensible content type
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", ["index.html", "landing.html"])
def test_every_referenced_asset_is_served(client, name):
    index_html = (STATIC / name).read_text(encoding="utf-8")
    # Strip URL fragments: /icons.svg#shield-check is a request for /icons.svg.
    refs = sorted({m.split('#', 1)[0] for m in LOCAL_REF.findall(index_html)})
    assert refs, f"{name} references no local assets"
    for ref in refs:
        response = client.get(ref)
        response.close()  # send_file streams the file; close it so no handle leaks
        assert response.status_code == 200, f"{ref} -> {response.status_code}"
        if ref.endswith(".css"):
            assert "text/css" in response.headers["Content-Type"], ref
        elif ref.endswith(".svg"):
            assert "image/svg" in response.headers["Content-Type"], ref
        elif ref.endswith(".js"):
            assert "javascript" in response.headers["Content-Type"], ref


def test_three_stylesheets_in_order_and_old_file_gone(client, index_html):
    css = [r for r in LOCAL_REF.findall(index_html) if r.endswith(".css")]
    assert css == ["/css/tokens.css", "/css/base.css", "/css/components.css"], css
    assert "/styles.css" not in index_html
    assert not (STATIC / "styles.css").exists()


# --------------------------------------------------------------------------- #
# 2. nothing leaves the origin
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", ["index.html", "landing.html"])
def test_html_has_no_external_origins(name):
    text = (STATIC / name).read_text(encoding="utf-8")
    offenders = {u for u in ABSOLUTE_URL.findall(text) if u.rstrip("/") not in URL_ALLOWED}
    assert not offenders, f"external references in {name}: {offenders}"


@pytest.mark.parametrize("css_file", sorted(p.name for p in CSS_DIR.glob("*.css")))
def test_css_has_no_external_origins(css_file):
    text = (CSS_DIR / css_file).read_text(encoding="utf-8")
    assert not ABSOLUTE_URL.findall(text), f"external reference in {css_file}"
    assert "@import" not in text, f"@import is not offline-safe in {css_file}"


def test_no_font_or_asset_request_leaves_the_origin(client):
    # The dashboard must render with no network (NFR-01). Every icon it asks for is
    # served locally; use a real request to prove it.
    response = client.get("/icons.svg")
    assert response.status_code == 200
    assert "image/svg" in response.headers["Content-Type"]


# --------------------------------------------------------------------------- #
# 3. the CSP must not have been weakened
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("path", ["/", "/welcome", "/console"])
def test_content_security_policy_not_weakened(client, path):
    response = client.get(path)
    assert response.status_code == 200
    csp = response.headers.get("Content-Security-Policy", "")
    assert "unsafe-eval" not in csp
    # We did not add inline-script allowances in this phase. If a future change needs
    # one it must be deliberate, reviewed, and not smuggled in here.
    assert "unsafe-inline" not in csp, csp


# --------------------------------------------------------------------------- #
# 4. the token contract
# --------------------------------------------------------------------------- #
def test_tokens_css_defines_the_whole_contract():
    text = (CSS_DIR / "tokens.css").read_text(encoding="utf-8")
    defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", text))
    missing = REQUIRED_TOKENS - defined
    assert not missing, f"tokens.css is missing: {sorted(missing)}"


def test_density_switches_on_the_body_mode_attribute():
    text = (CSS_DIR / "tokens.css").read_text(encoding="utf-8")
    assert 'body[data-mode="pro"]' in text
    # "home" is accepted as an alias for the attribute the app writes today.
    assert 'body[data-mode="home"]' in text
    assert 'body[data-mode="layman"]' in text


# --------------------------------------------------------------------------- #
# 5. no colour literal escapes the token file
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", STYLESHEETS)
def test_no_hex_literals_outside_tokens(name):
    text = (CSS_DIR / name).read_text(encoding="utf-8")
    offenders = HEX.findall(text)
    assert not offenders, f"{name} contains literal colours: {offenders}"


def test_rgba_literals_stay_in_tokens_too():
    for name in STYLESHEETS:
        text = (CSS_DIR / name).read_text(encoding="utf-8")
        assert "rgba(" not in text, f"{name} hard-codes an rgba colour"


# --------------------------------------------------------------------------- #
# 6. packaging includes the new asset types
# --------------------------------------------------------------------------- #
def test_package_data_covers_new_asset_types(repo_root):
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    # The glob that ships web/static must cover css, svg and woff2 by pattern.
    assert 'web/static/**/*' in pyproject, (
        "package-data no longer globs web/static/**/* — new .css/.svg/.woff2 files "
        "would be missing from an installed package"
    )
    for relative in ("css/tokens.css", "css/base.css", "css/components.css", "css/landing.css", "icons.svg",
                     "landing.html", "dial.js", "landing/scene.mjs", "vendor/three.module.min.mjs",
                     "vendor/lenis.mjs", "fonts/Archivo-var.woff2"):
        assert (STATIC / relative).is_file(), f"missing asset: {relative}"


# --------------------------------------------------------------------------- #
# 7. [hidden], motion and performance guards
# --------------------------------------------------------------------------- #
def test_hidden_attribute_always_wins():
    text = (CSS_DIR / "base.css").read_text(encoding="utf-8")
    assert "[hidden]" in text and "display: none !important" in text


def test_no_forbidden_effects_in_css():
    for name in STYLESHEETS:
        text = (CSS_DIR / name).read_text(encoding="utf-8")
        assert "backdrop-filter" not in text
        assert "filter: blur" not in text
        assert "infinite" not in text


def test_reduced_motion_is_honoured():
    text = (CSS_DIR / "base.css").read_text(encoding="utf-8")
    assert "prefers-reduced-motion: reduce" in text


def test_motion_only_animates_opacity_transform_or_colour():
    text = (CSS_DIR / "components.css").read_text(encoding="utf-8")
    bodies = " ".join(re.findall(r"@keyframes\s+[\w-]+\s*\{(.*)", text))
    assert bodies, "components.css defines no keyframes"
    for forbidden in ("background", "color:", "left:", "top:", "width", "height", "box-shadow"):
        assert forbidden not in bodies, f"keyframes animate {forbidden!r}; only opacity/transform are allowed"
    assert "opacity" in bodies and "transform" in bodies


# --------------------------------------------------------------------------- #
# 8. the icon sprite is valid and every referenced symbol exists
# --------------------------------------------------------------------------- #
def _symbol_ids() -> set[str]:
    root = ET.parse(STATIC / "icons.svg").getroot()
    ns = "{http://www.w3.org/2000/svg}"
    return {el.get("id", "") for el in root.iter(f"{ns}symbol")}


def test_icon_sprite_is_valid_svg_with_symbols():
    ids = _symbol_ids()
    assert len(ids) >= 30, f"only {len(ids)} symbols defined"
    for required in ("alert-info", "alert-medium", "alert-critical", "shield-check", "act-close"):
        assert required in ids


def test_index_html_icon_references_exist(index_html):
    ids = _symbol_ids()
    used = set(re.findall(r'/icons\.svg#([a-z0-9-]+)', index_html))
    assert used, "no sprite icons used in index.html"
    assert used <= ids, f"index.html uses unknown symbols: {sorted(used - ids)}"


def test_severity_icons_in_client_exist():
    ids = _symbol_ids()
    client_js = (STATIC / "app.js").read_text(encoding="utf-8")
    used = set(re.findall(r"icon:\s*'([a-z0-9-]+)'", client_js))
    assert used, "no severity icons found in app.js"
    assert used <= ids, f"app.js references unknown symbols: {sorted(used - ids)}"


def test_no_emoji_glyphs_remain_in_client_or_markup(index_html):
    client_js = (STATIC / "app.js").read_text(encoding="utf-8")
    # The old severity glyphs and the shield emoji must be gone.
    for glyph in ("ℹ", "▲", "⚠", "⛔", "&#128737;"):
        assert glyph not in client_js, f"emoji glyph {glyph!r} still in app.js"
        assert glyph not in index_html, f"emoji glyph {glyph!r} still in index.html"


# --------------------------------------------------------------------------- #
# 9. landing page, console and what the browser is sent where
# --------------------------------------------------------------------------- #
def test_signed_out_visitors_get_the_landing_page(client):
    page = client.get("/")
    assert page.status_code == 200 and b'class="landing"' in page.data
    assert "Cookie" in page.headers["Vary"], "a cache must not serve one visitor's answer to another"
    assert b'id="login-form"' in client.get("/console").data


def test_signed_in_browsers_skip_the_landing_page(client):
    client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    response = client.get("/")
    assert response.status_code == 302 and response.headers["Location"].endswith("/console")
    assert b'class="landing"' in client.get("/welcome").data, "/welcome shows it even when signed in"


def test_page_modules_and_fonts_have_usable_types(client):
    """A module served with a non-JavaScript type is refused by the browser (nosniff)."""
    for path in ("/landing/landing.mjs", "/landing/scene.mjs", "/vendor/lenis.mjs", "/vendor/three.module.min.mjs"):
        response = client.get(path)
        response.close()
        assert "javascript" in response.headers["Content-Type"], path
    response = client.get("/fonts/Archivo-var.woff2")
    response.close()
    assert response.status_code == 200


def test_module_types_do_not_depend_on_the_operating_system(settings):
    """Windows maps .mjs to text/plain; the app's own table must win."""
    from sentrypi.app import create_app

    mimetypes.add_type("text/plain", ".mjs")
    try:
        app = create_app(settings, simulate=True, scenario=None, notify=False, initial_password=PASSWORD)
        response = app.test_client().get("/landing/landing.mjs")
        response.close()
        assert "javascript" in response.headers["Content-Type"]
    finally:
        mimetypes.add_type("text/javascript", ".mjs")


def test_vendored_code_and_fonts_ship_their_licences():
    for relative in ("vendor/three-LICENSE.txt", "vendor/lenis-LICENSE.txt",
                     "fonts/Archivo-OFL.txt", "fonts/IBMPlexMono-OFL.txt"):
        assert (STATIC / relative).stat().st_size > 500, relative


def test_palette_meets_its_contrast_targets():
    """Also fails when the committed report no longer matches the tokens."""
    result = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "contrast_report.py"), "--check"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr


def test_brass_is_never_an_alert_colour():
    """The palette's one rule: brass marks what the owner can act on, never a severity."""
    text = (CSS_DIR / "tokens.css").read_text(encoding="utf-8")
    for token in re.findall(r"(--(?:sev|status)-[a-z-]+):\s*([^;]+);", text):
        assert "brass" not in token[1] and "#C2A15A" not in token[1].upper(), token


# --------------------------------------------------------------------------- #
# Dashboard ↔ API auth contract
# --------------------------------------------------------------------------- #
def test_dashboard_follows_the_cookie_session_contract():
    """Regression: since f0df5aa the login response carries no bearer token (the session
    is an HttpOnly cookie), but app.js still read ``result.token`` and never sent the
    CSRF header, so every dashboard POST, including the forced first-login password
    change, failed with "CSRF token missing or mismatched". The real-browser check is
    scripts/e2e_dashboard_smoke.py (CI job ``e2e``); this guards the contract cheaply.
    """
    from sentrypi.api.routes import CSRF_HEADER_NAME, CSRF_TOKEN_NAME

    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert CSRF_HEADER_NAME in js and CSRF_TOKEN_NAME in js, "mutations must echo the CSRF cookie"
    assert "result.token" not in js, "the login response no longer contains a token"
    assert "localStorage.setItem('sentrypi.token'" not in js, "credentials must not be script-readable"
    assert "?token=" not in js, "the SSE stream must not carry a credential in its URL"
    assert "/api/v1/auth/logout" in js, "sign-out must revoke the server-side session"


def test_login_response_sets_cookies_and_no_bearer_token(client):
    resp = client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    assert resp.status_code == 200
    body = resp.get_json()
    assert "token" not in body and body.get("csrf_token")
    cookies = resp.headers.getlist("Set-Cookie")
    assert any(c.startswith("sentrypi_session=") and "HttpOnly" in c for c in cookies)
    assert any(c.startswith("sentrypi_csrf=") and "HttpOnly" not in c for c in cookies)


def test_cookie_session_mutation_succeeds_with_the_csrf_header(client):
    """What the dashboard now does: cookie session + X-CSRF-Token echo."""
    login = client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    csrf = login.get_json()["csrf_token"]
    without = client.post("/api/v1/auth/change-password",
                          json={"current": PASSWORD, "new": "Rotated-Password-67890"})
    assert without.status_code == 403 and without.get_json()["error"]["code"] == "csrf_required"
    with_header = client.post("/api/v1/auth/change-password",
                              json={"current": PASSWORD, "new": "Rotated-Password-67890"},
                              headers={"X-CSRF-Token": csrf})
    assert with_header.status_code == 200, with_header.get_json()
