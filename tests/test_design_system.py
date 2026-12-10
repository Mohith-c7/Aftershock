"""Design-system gate for the dashboard (docs/DESIGN.md).

These tests fail when a change leaves the system: a colour or size that is not a token, an inline
style, a class that no stylesheet rule defines, a page with a broken heading outline. They read
the stylesheet, the templates and the rendered pages; nothing here needs a browser.
"""

from __future__ import annotations

import importlib.util
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "src" / "aftershock" / "web"
CSS = (WEB / "static" / "app.css").read_text(encoding="utf-8")
JS = (WEB / "static" / "app.js").read_text(encoding="utf-8")
THEME_JS = (WEB / "static" / "theme.js").read_text(encoding="utf-8")
TEMPLATES = {p.name: p.read_text(encoding="utf-8") for p in sorted((WEB / "templates").glob("*.html"))}

CSS_NO_COMMENTS = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
_token_block = re.search(r":root\s*\{(.*?)\n\}", CSS_NO_COMMENTS, flags=re.S)
TOKEN_BLOCK = _token_block.group(1)
FONT_FACES = re.findall(r"@font-face\s*\{([^}]*)\}", CSS_NO_COMMENTS)
# everything except the token block and the @font-face blocks that define the bundled typeface
RULES = re.sub(r"@font-face\s*\{[^}]*\}", "", CSS_NO_COMMENTS.replace(_token_block.group(0), ""))
TOKENS = dict(re.findall(r"(--[\w-]+)\s*:\s*([^;]+);", TOKEN_BLOCK))
INLINE_TOKENS = {"--value"}  # set per element from data, e.g. the budget meter's width


def declarations(prop_pattern: str) -> list[tuple[str, str]]:
    """(property, value) for every declaration outside the token block whose property matches."""
    return [(m.group(1), m.group(2).strip())
            for m in re.finditer(rf"(?<![\w-])({prop_pattern})\s*:\s*([^;{{}}]+)", RULES)]


# ---- tokens ------------------------------------------------------------------------------------

def test_colours_only_come_from_tokens():
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b", RULES), "hex colour outside the token block"
    assert not re.findall(r"\b(?:rgba?|hsla?|oklch|oklab|lab|lch|color-mix)\(", RULES), "colour function outside the token block"


def test_every_token_is_defined_and_used():
    used = set(re.findall(r"var\((--[\w-]+)", CSS_NO_COMMENTS))
    assert used - set(TOKENS) - INLINE_TOKENS == set(), "var() of a token that is not defined"
    assert set(TOKENS) - used == set(), "token defined but never used: remove it"


def test_every_colour_token_has_a_light_and_a_dark_value():
    for name, value in TOKENS.items():
        if "#" in value:
            assert re.sub(r"light-dark\(\s*#[0-9A-Fa-f]{6,8}\s*,\s*#[0-9A-Fa-f]{6,8}\s*\)", "", value).count("#") == 0, name


@pytest.mark.parametrize("prop, allowed", [
    ("font-size", r"var\(--text-[\w]+\)|inherit"),
    ("line-height", r"var\(--lh-[\w]+\)"),
    ("font-weight", r"400|500|600|inherit"),
    ("border-radius", r"var\(--radius(?:-[\w]+)?\)|50%"),
    ("z-index", r"var\(--z-[\w]+\)"),
    ("font-family", r"var\(--(?:font|mono)\)|inherit"),
])
def test_scales_are_closed(prop: str, allowed: str):
    bad = [f"{p}: {v}" for p, v in declarations(prop) if not re.fullmatch(allowed, v)]
    assert not bad, f"use a token: {bad}"


def test_the_typeface_ships_with_the_dashboard():
    """Fonts are bundled: no page may depend on a font the machine happens to have, or on a CDN."""
    assert len(FONT_FACES) == 2
    for block in FONT_FACES:
        family = re.search(r'font-family:\s*"([^"]+)"', block).group(1)
        file = re.search(r'url\("([^"]+)"\)', block).group(1)
        assert "/" not in file and (WEB / "static" / file).is_file(), file
        token = "--font" if family == "Geist" else "--mono"
        assert TOKENS[token].startswith(f'"{family}",'), f"{token} must start with the bundled family"
    assert (WEB / "static" / "Geist-LICENSE.txt").is_file(), "the font licence must ship with the fonts"
    assert "http" not in CSS_NO_COMMENTS, "the stylesheet must not load anything from another server"


def test_spacing_is_on_the_grid():
    bad = []
    for prop, value in declarations(r"padding(?:-[a-z-]+)?|margin(?:-[a-z-]+)?|gap|row-gap|column-gap"):
        rest = re.sub(r"calc\(var\(--space-[\w]+\) \* -1\)|var\(--space-[\w]+\)", " ", value)
        if [part for part in rest.split() if part not in ("0", "auto", "1px")]:
            bad.append(f"{prop}: {value}")
    assert not bad, f"spacing must be 0, auto, 1px or a --space token: {bad}"


def test_no_transition_all_and_important_only_for_reduced_motion():
    assert not re.search(r"transition(?:-property)?\s*:\s*all\b", RULES)
    reduced = re.search(r"@media \(prefers-reduced-motion: reduce\)\s*\{.*?\n\}", RULES, flags=re.S).group(0)
    assert RULES.count("!important") == reduced.count("!important")


def test_focus_and_motion_floor():
    assert ":focus-visible" in RULES and "prefers-reduced-motion" in RULES
    for selector in re.findall(r"([^{}]+)\{[^{}]*outline\s*:\s*none", RULES):
        assert selector.strip() in (":focus", ".input:focus-visible"), f"outline removed without a replacement: {selector.strip()}"


# ---- contrast (WCAG 2.2: 4.5:1 for text, 3:1 for controls and meaningful graphics) -----------

def _pair(token: str) -> tuple[str, str]:
    light, dark = re.search(r"light-dark\(\s*(#[0-9A-Fa-f]{6})\s*,\s*(#[0-9A-Fa-f]{6})\s*\)", TOKENS[token]).groups()
    return light, dark


def _luminance(hex_colour: str) -> float:
    def channel(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_colour[i:i + 2], 16) / 255 for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


TEXT_PAIRS = [(fg, bg) for fg in ("--text", "--text-2", "--text-3", "--accent") for bg in ("--bg-page", "--bg", "--bg-subtle", "--bg-raised")] + [
    ("--text", "--accent-bg"), ("--text-2", "--accent-bg"), ("--text", "--warning-bg"), ("--text", "--code-hit"), ("--ink-text", "--ink"),
    ("--success-text", "--success-bg"), ("--danger-text", "--danger-bg"),
    ("--warning-text", "--warning-bg"), ("--code-hit-text", "--code-hit"), ("--bg", "--accent"),
]
GRAPHIC_PAIRS = [(fg, bg) for fg in ("--border-control", "--accent", "--success", "--danger", "--warning",
                                     "--sev-critical", "--sev-high", "--sev-medium", "--sev-low")
                 for bg in ("--bg-page", "--bg", "--bg-subtle")]
# status dots also sit on the selected row's tint
GRAPHIC_PAIRS += [(fg, "--accent-bg") for fg in ("--accent", "--success", "--danger", "--warning")]


@pytest.mark.parametrize("fg, bg", TEXT_PAIRS)
def test_text_contrast(fg: str, bg: str):
    for theme, a, b in zip(("light", "dark"), _pair(fg), _pair(bg)):
        assert contrast(a, b) >= 4.5, f"{fg} on {bg} is {contrast(a, b):.2f}:1 in {theme}"


@pytest.mark.parametrize("fg, bg", GRAPHIC_PAIRS)
def test_graphic_contrast(fg: str, bg: str):
    for theme, a, b in zip(("light", "dark"), _pair(fg), _pair(bg)):
        assert contrast(a, b) >= 3, f"{fg} on {bg} is {contrast(a, b):.2f}:1 in {theme}"


# ---- templates and script ----------------------------------------------------------------------

CSS_CLASSES = set(re.findall(r"\.(-?[_a-zA-Z][\w-]*)", re.sub(r"\{[^{}]*\}", "{}", RULES)))
HOOK_CLASSES = {"st-pass", "st-fail"}  # asserted by tests, deliberately unstyled


def _template_classes(source: str) -> set[str]:
    found: set[str] = set()
    for attr in re.findall(r'class="([^"]*)"', source):
        for expression in re.findall(r"\{\{.*?\}\}", attr):
            # string literals the expression can output, not the ones it only compares against
            for literal in re.finditer(r"'([^']*)'", expression):
                if not expression[:literal.start()].rstrip().endswith(("==", "!=")):
                    found.update(literal.group(1).split())
        static = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", attr)
        found.update(c for c in static.split() if re.fullmatch(r"[\w-]+", c) and not c.endswith("-"))
    return found


@pytest.mark.parametrize("name", TEMPLATES)
def test_template_uses_only_defined_classes(name: str):
    unknown = _template_classes(TEMPLATES[name]) - CSS_CLASSES - HOOK_CLASSES
    assert not unknown, f"{name}: no stylesheet rule for {sorted(unknown)} (use an existing component, see docs/DESIGN.md)"


@pytest.mark.parametrize("name", TEMPLATES)
def test_template_has_no_inline_styles_or_handlers(name: str):
    source = TEMPLATES[name]
    styles = re.findall(r'style="([^"]*)"', source)
    assert all(re.fullmatch(r"\s*--[\w-]+\s*:[^;]*;?\s*", s) for s in styles), \
        f"{name}: inline style (only a custom property carrying data is allowed): {styles}"
    assert "<style" not in source and not re.search(r"\son[a-z]+=\"", source), f"{name}: inline <style> or event handler"


@pytest.mark.parametrize("name", TEMPLATES)
def test_buttons_are_typed_and_icon_buttons_are_named(name: str):
    for tag in re.findall(r"<button\b[^>]*>", TEMPLATES[name]):
        assert "type=" in tag, f"{name}: <button> without type: {tag}"
    for tag in re.findall(r"<(?:button|a|summary)\b[^>]*\bbtn-icon\b[^>]*>", TEMPLATES[name]):
        assert "aria-label=" in tag, f"{name}: icon-only control without aria-label: {tag}"


def _script_classes() -> set[str]:
    used: set[str] = set()
    for group in re.findall(r'classList\.(?:add|remove|toggle|contains)\(\s*"([\w -]+)"', JS + THEME_JS):
        used.update(group.split())
    for group in re.findall(r'class(?:Name)?\s*=\s*\\?"([\w -]+?)\\?"', JS):
        used.update(group.split())
    return used


def test_script_uses_defined_classes_and_no_inline_styles():
    used = {c for c in _script_classes() if not c.endswith("-")}
    assert used - CSS_CLASSES == set(), f"app.js uses classes with no stylesheet rule: {sorted(used - CSS_CLASSES)}"
    assert not re.search(r"\.style\.(?!setProperty\(\"--)", JS), "app.js sets an inline style: toggle a class instead"


def test_stylesheet_has_no_unused_classes():
    used = _script_classes()
    for source in TEMPLATES.values():
        used |= _template_classes(source)
    # classes built from a value: badge-{{ status }}, sev-{{ severity }}, state-{{ kind }}
    built = {c for c in CSS_CLASSES if c.startswith(("badge-", "sev-", "state-"))}
    selectors = JS + "".join(TEMPLATES.values())  # e.g. $(".loc", row)
    unused = {c for c in CSS_CLASSES - used - built if f".{c}" not in selectors}
    assert not unused, f"no template or script uses {sorted(unused)}: delete the rules"


# ---- rendered pages ----------------------------------------------------------------------------

class _Outline(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.headings: list[int] = []
        self.ids: list[str] = []
        self.refs: list[str] = []
        self.problems: list[str] = []
        self.in_label = 0

    def handle_endtag(self, tag: str) -> None:
        if tag == "label":
            self.in_label -= 1

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if a.get("id"):
            self.ids.append(a["id"])
        self.refs += (a.get("aria-labelledby") or "").split() + (a.get("aria-describedby") or "").split()
        if tag == "a" and not a.get("href"):
            self.problems.append("link without href")
        if tag == "label":
            self.in_label += 1
        if tag in ("input", "select") and a.get("type") != "hidden" and not (self.in_label or a.get("id") or a.get("aria-label")):
            self.problems.append(f"<{tag} name={a.get('name')}> is not inside a label and has no id or aria-label")
        if tag == "img" and "alt" not in a:
            self.problems.append("image without alt")


@pytest.fixture(scope="module")
def pages(tmp_path_factory) -> dict[str, str]:
    pytest.importorskip("fastapi")
    pytest.importorskip("jinja2")
    from fastapi.testclient import TestClient

    from aftershock.web.app import create_app

    spec = importlib.util.spec_from_file_location("seed_design_demo", ROOT / "scripts" / "seed_design_demo.py")
    seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    out: dict[str, str] = {}
    for label, empty in (("demo", False), ("empty", True)):
        home = tmp_path_factory.mktemp(label)
        seed.seed(home, empty=empty)
        client = TestClient(create_app(home / "aftershock.db", require_login=False), base_url="http://127.0.0.1")
        paths = ["/", "/findings", "/findings?status=new", "/findings?q=nothing-matches", "/rules", "/advisories", "/missing"]
        if not empty:
            paths += ["/findings/1", "/findings/2", "/rules/1", "/rules/3", "/rules/4", "/rules/6",
                      "/advisories/GHSA-xc3p-ff3m-f46v", "/advisories/PYSEC-2022-304"]
        for path in paths:
            response = client.get(path)
            assert response.status_code == (404 if path == "/missing" else 200), path
            out[f"{label} {path}"] = response.text
    login = TestClient(create_app(home / "aftershock.db", require_login=True), base_url="http://127.0.0.1").get("/login")
    out["login"] = login.text
    return out


def test_pages_have_a_sound_outline(pages: dict[str, str]):
    for name, html in pages.items():
        outline = _Outline()
        outline.feed(html)
        assert outline.headings.count(1) == 1, f"{name}: needs exactly one h1, has {outline.headings.count(1)}"
        levels = outline.headings
        assert all(b - a <= 1 for a, b in zip(levels, levels[1:])), f"{name}: heading level skipped: {levels}"
        assert len(outline.ids) == len(set(outline.ids)), f"{name}: duplicate id"
        assert set(outline.refs) <= set(outline.ids), f"{name}: aria reference to a missing id: {set(outline.refs) - set(outline.ids)}"
        assert not outline.problems, f"{name}: {outline.problems}"
        assert 'id="content"' in html and "{{" not in html and "{%" not in html, name


def test_pages_render_only_data_styles(pages: dict[str, str]):
    for name, html in pages.items():
        for style in re.findall(r'style="([^"]*)"', html):
            assert re.fullmatch(r"\s*--[\w-]+\s*:[^;]*;?\s*", style), f"{name}: inline style {style!r}"
