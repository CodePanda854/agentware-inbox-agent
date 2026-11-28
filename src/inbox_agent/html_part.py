"""HTML-part splitting: what a reader would see vs what is hidden.

The sandbox mail adapter feeds the `text/html` part through
`split_html`, which returns (visible_text, hidden_text). The loop runs
the hidden text through the same injection scan as the body: text a
sender styled invisible is a classic place to plant instructions for
an automated reader (white-on-white paragraphs, 1px fonts, off-screen
divs), so it is treated as untrusted data to be scanned — never as
instructions, and never merged into the visible body.

The splitter is a small hand-rolled scanner over tags and inline
`style` attributes (stdlib only, zero dependencies, like the rest of
this project). An element counts as hidden when it — or any ancestor —
carries one of these signals:

  - `display:none` or `visibility:hidden` / `collapse`
  - `opacity:0`
  - `font-size` of 0 (any unit) or at most 1px / 1pt
  - foreground colour equal to the effective background colour
    (white-on-white and friends)
  - off-screen placement: `position:absolute/fixed` with a left/top
    offset of -100px or beyond, or `text-indent` of -999px or beyond
  - the boolean `hidden` attribute

Honest limits, by design:
  - Only inline `style` attributes and the `hidden` attribute are
    inspected. CSS in <style> blocks or external stylesheets is NOT
    evaluated (<style> content is discarded unread), and class- or
    id-based hiding is invisible to this scanner.
  - Colour comparison understands #rgb / #rrggbb, rgb(r, g, b) and a
    small table of common colour names. hsl(), CSS variables and
    `currentColor` are treated as "unknown", and unknown never proves
    hiding — the colour rule fires only on a positive match.
  - <script> content is discarded, never returned as text.
  - Malformed HTML is handled tolerantly (best-effort tag stack);
    nothing here validates markup.
"""
from __future__ import annotations

import html as _html
import re

_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)\b[^>]*>.*?(?:</\1\s*>|$)", re.S | re.I)
_TOKEN_RE = re.compile(r"<[^>]*>|[^<]+")
_TAG_RE = re.compile(r"^<\s*(/?)\s*([a-zA-Z][a-zA-Z0-9]*)\b(.*?)>$", re.S)
_ATTR_RE = re.compile(
    r"""([a-zA-Z-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?""")

_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input",
              "link", "meta", "param", "source", "track", "wbr"}
_BLOCK_TAGS = {"p", "div", "br", "tr", "li", "ul", "ol", "table",
               "h1", "h2", "h3", "h4", "h5", "h6", "blockquote",
               "section", "article", "header", "footer"}

_NAMED_COLORS = {
    "white": "#ffffff", "black": "#000000", "red": "#ff0000",
    "green": "#008000", "blue": "#0000ff", "yellow": "#ffff00",
    "gray": "#808080", "grey": "#808080", "silver": "#c0c0c0",
    "maroon": "#800000", "purple": "#800080", "fuchsia": "#ff00ff",
    "lime": "#00ff00", "olive": "#808000", "navy": "#000080",
    "teal": "#008080", "aqua": "#00ffff", "orange": "#ffa500",
}


def _norm_color(value: str | None) -> str | None:
    """Normalise a CSS colour to #rrggbb, or None when unrecognised."""
    if not value:
        return None
    v = value.strip().lower()
    if v in _NAMED_COLORS:
        return _NAMED_COLORS[v]
    m = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", v)
    if m:
        digits = m.group(1)
        if len(digits) == 3:
            digits = "".join(c * 2 for c in digits)
        return f"#{digits}"
    m = re.fullmatch(r"rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)", v)
    if m:
        return "#%02x%02x%02x" % tuple(int(g) for g in m.groups())
    return None


def _parse_style(attr: str) -> dict[str, str]:
    style: dict[str, str] = {}
    for decl in attr.split(";"):
        key, sep, value = decl.partition(":")
        if not sep:
            continue
        value = value.strip().lower().replace("!important", "").strip()
        if value:
            style[key.strip().lower()] = value
    return style


def _parse_attrs(attr_text: str) -> dict[str, str | None]:
    attrs: dict[str, str | None] = {}
    for m in _ATTR_RE.finditer(attr_text):
        value = next((g for g in m.groups()[1:] if g is not None), None)
        attrs[m.group(1).lower()] = value
    return attrs


def _length(value: str | None) -> tuple[float, str] | None:
    """(number, unit) for a CSS length like '-9999px' or '0', else None."""
    if not value:
        return None
    m = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*(px|pt|em|rem|%)?", value.strip())
    if not m:
        return None
    return float(m.group(1)), (m.group(2) or "")


def _bg_color(style: dict[str, str]) -> str | None:
    """Background colour from background-color, or the first colour
    token of the background shorthand."""
    if "background-color" in style:
        return _norm_color(style["background-color"])
    shorthand = style.get("background")
    if shorthand:
        for token in re.split(r"\s+", shorthand):
            colour = _norm_color(token)
            if colour:
                return colour
    return None


def _is_hidden(style: dict[str, str], eff_color: str | None,
               eff_bg: str | None) -> bool:
    if style.get("display") == "none":
        return True
    if style.get("visibility") in ("hidden", "collapse"):
        return True
    opacity = style.get("opacity")
    if opacity is not None:
        try:
            if float(opacity) == 0:
                return True
        except ValueError:
            pass
    size = _length(style.get("font-size"))
    if size is not None:
        number, unit = size
        if number == 0 or (unit in ("px", "pt") and number <= 1):
            return True
    if style.get("position") in ("absolute", "fixed"):
        for side in ("left", "top"):
            offset = _length(style.get(side))
            if offset is not None and offset[0] <= -100:
                return True
    indent = _length(style.get("text-indent"))
    if indent is not None and indent[0] <= -999:
        return True
    return eff_color is not None and eff_color == eff_bg


class _Frame:
    __slots__ = ("tag", "hidden", "color", "bg")

    def __init__(self, tag: str, hidden: bool,
                 color: str | None, bg: str | None):
        self.tag = tag
        self.hidden = hidden
        self.color = color
        self.bg = bg


def _clean(chunks: list[str]) -> str:
    text = "".join(chunks)
    lines = []
    for line in text.split("\n"):
        line = re.sub(r"[ \t]+", " ", line).strip()
        if line:
            lines.append(line)
    return "\n".join(lines)


def split_html(html_text: str) -> tuple[str, str]:
    """Split an HTML part into (visible_text, hidden_text).

    Both are plain text: tags stripped, entities decoded, script and
    style content discarded. Text inside a hidden element (by the
    rules in the module docstring) goes to hidden_text; all other
    text goes to visible_text."""
    if not html_text:
        return "", ""
    cleaned = _SCRIPT_STYLE_RE.sub("", _COMMENT_RE.sub("", html_text))
    visible: list[str] = []
    hidden: list[str] = []
    stack: list[_Frame] = [_Frame("", False, None, None)]

    def current() -> _Frame:
        return stack[-1]

    for token in _TOKEN_RE.findall(cleaned):
        if not token.startswith("<"):
            text = _html.unescape(token)
            (hidden if current().hidden else visible).append(text)
            continue
        m = _TAG_RE.match(token)
        if m is None:  # doctype, processing instruction, stray "<...>"
            continue
        closing, tag, attr_text = m.group(1), m.group(2).lower(), m.group(3)
        if closing:
            # Pop up to and including the matching open tag; a close
            # tag with no match is ignored (tolerant, not validating).
            for i in range(len(stack) - 1, 0, -1):
                if stack[i].tag == tag:
                    del stack[i:]
                    break
            continue
        attrs = _parse_attrs(attr_text)
        style = _parse_style(attrs.get("style") or "")
        parent = current()
        eff_color = _norm_color(style.get("color")) or parent.color
        eff_bg = _bg_color(style) or parent.bg
        own_hidden = ("hidden" in attrs
                      or _is_hidden(style, eff_color, eff_bg))
        frame = _Frame(tag, parent.hidden or own_hidden, eff_color, eff_bg)
        if tag == "img":
            # Alt text renders in place of the image, so it inherits
            # the img element's own visibility.
            alt = attrs.get("alt")
            if alt:
                (hidden if frame.hidden else visible).append(
                    _html.unescape(alt))
        if tag in _BLOCK_TAGS:
            (hidden if frame.hidden else visible).append("\n")
        if tag not in _VOID_TAGS and not attr_text.rstrip().endswith("/"):
            stack.append(frame)
    return _clean(visible), _clean(hidden)
