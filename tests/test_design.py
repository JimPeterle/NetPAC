"""The preview of the new design is hidden and only loaded on request (see web/views/design.py)."""

from pathlib import Path

APP = Path(__file__).parents[1] / "app"
PREVIEW = {"_design.html"}


def test_every_page_with_the_stylesheet_offers_the_preview():
    pages = [path for path in (APP / "templates").glob("*.html") if "static_file('styles.css')" in path.read_text()]
    assert pages
    for path in pages:
        text = path.read_text()
        assert text.index("static_file('styles.css')") < text.index("{% include '_design.html' %}"), path.name


def test_no_page_links_to_the_preview():
    for path in (APP / "templates").glob("*.html"):
        text = path.read_text()
        assert "design.switch" not in text and "/design/" not in text, path.name
        assert path.name in PREVIEW or "design-new.css" not in text, path.name


def test_preview_is_only_loaded_with_the_cookie():
    text = (APP / "templates" / "_design.html").read_text()
    assert text.index("request.cookies.get('netpac_design') == 'new'") < text.index("design-new.css")
