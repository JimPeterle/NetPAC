"""The preview of the new design is hidden and only loaded on request (see web/views/design.py)."""

import re
from pathlib import Path

APP = Path(__file__).parents[1] / "app"
PREVIEW = {"_design.html", "_design_nav.html", "_design_filter.html", "dashboard_new.html", "host_form_new.html",
           "templates_new.html", "code_new.html", "help_new.html",
           "template_form_new.html", "_design_used_by.html",
           "schedule_form_new.html", "group_form_new.html"}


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
    assert text.index("{% if new_design %}") < text.index("design-new.css")


def test_other_pages_use_the_preview_only_behind_the_switch():
    for path in (APP / "templates").glob("*.html"):
        if path.name in PREVIEW:
            continue
        for line in path.read_text().splitlines():
            if "_design_" in line or "design-new" in line:
                assert line.strip().startswith("{% if new_design %}"), f"{path.name}: {line.strip()}"


def test_new_navigation_has_every_page_of_the_old_one():
    links = re.compile(r"url_for\('([\w.]+)'")
    base = (APP / "templates" / "base.html").read_text()
    old = base[base.index('<nav class="sidebar-nav">'):base.index("</nav>")]
    new = (APP / "templates" / "_design_nav.html").read_text()
    # the code page of the new design lists the playbooks together with the scripts
    code = (APP / "templates" / "code_new.html").read_text()
    assert set(links.findall(old)) == set(links.findall(new)) | {"playbooks.browse"}
    assert "url_for('playbooks.browse'" in code


def test_pictures_of_the_new_design_exist():
    css = (APP / "static" / "design-new.css").read_text()
    pictures = re.findall(r'url\("([^"]+)"\)', css)
    assert "design-login.svg" in pictures
    for name in pictures:
        assert (APP / "static" / name).is_file(), name
