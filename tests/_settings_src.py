"""The Settings page's source as one text, with its slide-over panels and script inlined.

settings.html includes one file per slide-over panel from templates/settings/panels/,
and its script from templates/settings/script/: one file per feature, each returning
the state and methods that ``settingsPage()`` spreads into itself.
Tests that read the page as text (a binding, a label, the order of two fields) read it
through ``settings_source()`` so they see every panel wherever it now lives. Each
``{%- include "settings/panels/<key>.html" %}`` line is replaced by that file minus its
header (the ``{# … #}`` comment and any ``{%- from … %}`` import), which gives back the
page exactly as it was before the split. Each ``{% include "settings/script/<name>.js" %}``
is replaced by that file as it stands.

Not a test file (no ``test_`` prefix): imported by tests, run by none.
"""
import os
import re

_TEMPLATES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "web_dashboard", "templates")
_INCLUDE = re.compile(r'^\{%- include "(settings/panels/[a-z0-9_]+\.html)" %\}$', re.M)
_SCRIPT = re.compile(r'^\{% include "(settings/script/[a-z0-9_]+\.js)" %\}$', re.M)
_HEADER = re.compile(r'\A(?:\{#.*?#\}\n|\{%- from [^%]*%\}\n)*', re.S)


def panel_body(rel):
    """One panel file as it reads inside the page: the header lines dropped."""
    with open(os.path.join(_TEMPLATES, rel), encoding="utf-8") as fh:
        return _HEADER.sub("", fh.read(), count=1).removesuffix("\n")


def script_body(rel):
    """One script file, as Jinja includes it: without its final newline."""
    with open(os.path.join(_TEMPLATES, rel), encoding="utf-8") as fh:
        return fh.read().removesuffix("\n")


def settings_source():
    """settings.html with every panel and script include replaced by the file itself."""
    with open(os.path.join(_TEMPLATES, "settings.html"), encoding="utf-8") as fh:
        src = fh.read()
    src = _SCRIPT.sub(lambda m: script_body(m.group(1)), src)
    return _INCLUDE.sub(lambda m: panel_body(m.group(1)), src)


def page_for(rel, text):
    """The page a template renders in, for checks that look names up page-wide: the
    whole Settings page for one of its panels (``rel`` relative to templates/), else
    the template's own ``text``."""
    rel = rel.replace("\\", "/")
    if rel.startswith("settings/panels/"):
        return settings_source()
    # A demo-cell form partial renders inside a component built from demo_cells.js (on
    # the cloud page and on the Demo hub alike), so its helpers are defined there.
    if rel.startswith("demo/_"):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "web_dashboard", "static", "js", "demo_cells.js"),
                  encoding="utf-8") as fh:
            return text + "\n" + fh.read()
    # A page whose script lives in static/js/<name>.js (loaded with static_url) is that
    # script as far as any check on its names, helpers or bindings is concerned.
    return text + page_scripts(text)


# app.js and demo_cells.js are loaded by base.html on EVERY page, so they are not any one
# page's own script; the checks that want them read static/js themselves.
_STATIC_JS = re.compile(r"static_url\('js/([A-Za-z0-9_.-]+\.js)'\)")
_GLOBAL_JS = {"app.js", "demo_cells.js"}


def page_scripts(text):
    """The static/js files ``text`` loads for itself, each behind a newline, or ''."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = ""
    for name in dict.fromkeys(_STATIC_JS.findall(text)):
        path = os.path.join(root, "web_dashboard", "static", "js", name)
        if name in _GLOBAL_JS or not os.path.isfile(path):
            continue        # not a page script, or text that only QUOTES static_url
        with open(path, encoding="utf-8") as fh:
            out += "\n" + fh.read()
    return out


def page_source(rel):
    """templates/<rel> read as the page it renders: its own text plus its static script.
    For tests that look a binding, a fetch or a handler up in the page's source."""
    with open(os.path.join(_TEMPLATES, rel), encoding="utf-8") as fh:
        return page_for(rel, fh.read())
