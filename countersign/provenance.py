"""Origin tracking: where was an account number written?

The guard sees every piece of text the agent is given. The instruction the
user typed has origin USER. Everything else (emails, invoices, web pages, tool
results) is UNTRUSTED, because an attacker can write it.

An account counts as "seen" in a text only if the text contains that exact
IBAN: a whole, checksum-valid token found by `iban.find_ibans`. There is no
substring matching, so words in a sentence or part of a longer number never
count. The tracker keeps each text and the position of every IBAN in it, so a
decision can point at the exact place.

Untrusted text is also read the way a screen shows it
(`find_ibans(rendered=True)`: `NL91&nbsp;ABNA&nbsp;...` is that account). An
account found only that way is marked, so a person is told it is not written
as one piece. The user's instruction is read strictly, because an account
found there can be trusted for a payee.

Being seen is never a reason to pay. It only separates "an account from
nowhere" (refused) from "an account a document asked for" (a person decides).

The tracker also knows which text of a document a reader does not see
(`hidden_text`): text styled not to show (on the element, or by a rule of
the document's own <style> elements that may apply to it), white, tiny or
almost transparent text, text clipped to nothing, comments, and alt and title
attributes. Rule T1 holds a payment whose amount or invoice number is written
there. That too can only make a payment wait. The reading is deliberately
simple, not a CSS engine: where it cannot tell, it calls text hidden, which
can only add holds.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

from .iban import _MARKUP, IbanMatch, _render, find_ibans
from .models import SightingRef, clean_label

USER_SOURCE = "your instruction"
UNNAMED = "unnamed document"


class Origin(str, Enum):
    USER = "user"
    UNTRUSTED = "untrusted"


# --- text a reader does not see ------------------------------------------------------

# Elements that hold no content of their own (nothing to close).
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link",
                   "meta", "param", "source", "track", "wbr"})
# Elements whose content a screen never shows.
_UNSHOWN = frozenset({"script", "style", "template"})
# Attributes whose text a reader does not see on the page.
_UNSHOWN_ATTRIBUTES = frozenset({"alt", "title", "aria-label", "aria-description", "placeholder"})
_ATTRIBUTE = re.compile(
    r"""([A-Za-z_:][-A-Za-z0-9_:.]*)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s"'=<>`]+))?""")
_LENGTH = re.compile(r"(-?[0-9]*\.?[0-9]+)\s*([a-z%]*)")
_NAMED_COLOURS = {"white": (255, 255, 255), "black": (0, 0, 0), "snow": (255, 250, 250),
                  "ivory": (255, 255, 240), "whitesmoke": (245, 245, 245)}
_WHITE = (255, 255, 255)
_INLINE = frozenset({
    "a", "abbr", "b", "bdi", "bdo", "big", "cite", "code", "data", "del", "dfn", "em",
    "font", "i", "ins", "kbd", "mark", "nobr", "q", "s", "samp", "small", "span", "strike",
    "strong", "sub", "sup", "time", "tt", "u", "var", "wbr",
})


def _faint(alpha: str) -> bool:
    """Is this alpha value (0.05, 5%) at most a tenth: text nobody can read?"""
    alpha = alpha.strip()
    number = float(alpha.rstrip("%"))
    return number <= (10 if alpha.endswith("%") else 0.1)


def _colour(value: str) -> tuple[int, ...] | str | None:
    """(r, g, b), "transparent" (also for an alpha of a tenth or less), or
    None when the value is not one we read."""
    value = value.strip().lower()
    if value in _NAMED_COLOURS:
        return _NAMED_COLOURS[value]
    if value == "transparent":
        return "transparent"
    if re.fullmatch(r"#[0-9a-f]{3,4}", value):
        if len(value) == 5 and int(value[4], 16) <= 1:
            return "transparent"
        return tuple(int(c * 2, 16) for c in value[1:4])
    if re.fullmatch(r"#[0-9a-f]{6}([0-9a-f]{2})?", value):
        if len(value) == 9 and int(value[7:], 16) <= 25:
            return "transparent"
        return tuple(int(value[i:i + 2], 16) for i in (1, 3, 5))
    found = re.fullmatch(r"(rgb|hsl)a?\(([^)]*)\)", value)
    if found:
        parts = [p.strip() for p in re.split(r"[\s,/]+", found.group(2).strip())]
        try:
            if len(parts) == 4 and _faint(parts[3]):
                return "transparent"
            if found.group(1) == "hsl":
                return None
            return tuple(min(max(int(float(p.rstrip("%"))), 0), 255) for p in parts[:3])
        except ValueError:
            return None
    return None


def _first_colour(value: str) -> tuple[int, ...] | str | None:
    """The colour in a `background` value such as "#333 url(x.png) no-repeat"."""
    for word in re.findall(r"(?:rgb|hsl)a?\([^)]*\)|#[0-9a-fA-F]+|[A-Za-z]+", value):
        colour = _colour(word)
        if colour is not None:
            return colour
    return None


def _length(value: str) -> tuple[float, str] | None:
    found = _LENGTH.match(value.strip())
    return (float(found.group(1)), found.group(2)) if found else None


_IMPORTANT = re.compile(r"!\s*important")


def _declarations(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """`color: red; font-size: 2px !important` as ({"color": "red"},
    {"font-size": "2px"}): the normal declarations, then the important ones."""
    normal: dict[str, str] = {}
    important: dict[str, str] = {}
    for part in text.split(";"):
        name, colon, value = part.partition(":")
        if colon:
            value = value.strip().lower()
            chosen = important if _IMPORTANT.search(value) else normal
            chosen[name.strip().lower()] = _IMPORTANT.sub("", value).strip()
    return normal, important


# --- a document's own style sheet --------------------------------------------------
#
# Read only as far as the element a rule is for: the last compound of each
# selector ("p.note", ".a.b", "#legal", "small", "*", "[data-x]"). What comes
# before it is not checked, so "body .note" counts for every element with the
# class note, a rule under a media condition ("max-width") counts as if the
# condition held, and so does a rule after a CSS parse error. That reads more
# rules as applying than a browser would, which can only call more text hidden.
#
# A rule that is certain to apply (one compound, no pseudo-class, no attribute
# value, the class and id written in the same case, outside any condition)
# takes part in a cascade with the element's own style: !important first, then
# the element's style, then specificity, then order. A rule that may apply adds
# its values to the one the cascade picks: text is hidden when any of them
# hides it. Rules for a state or a part of an element (":hover", "::before")
# are skipped, and so are the rules of "@media print", "@font-face",
# "@keyframes" and the like.

_STYLE_ELEMENT = re.compile(r"<style\b[^<>]{0,2000}>(.*?)(?:</style\s*>|\Z)",
                            re.DOTALL | re.IGNORECASE)
# Comments and HTML comment marks become a space, strings an empty string.
_CSS_NOISE = re.compile(r"""/\*.*?(?:\*/|\Z)|<!--|-->|"(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?""",
                        re.DOTALL)
_AT_RULE = re.compile(r"@(-?[a-z][-a-z]*)\s*(.*)", re.DOTALL | re.IGNORECASE)
_EVERY_SCREEN = re.compile(r"(?:only\s+)?(?:screen|all)")
_NO_SCREEN = re.compile(r"(?:only\s+)?(?:print|speech|aural|braille|embossed|tty)\b")
_SKIPPED_PSEUDO = re.compile(
    r"::|:(?:hover|focus|focus-within|focus-visible|active|visited|target|checked|before|after"
    r"|first-line|first-letter|placeholder|selection|marker|backdrop)(?![-a-z])", re.IGNORECASE)
_FUNCTIONAL_PSEUDO = re.compile(r":[-a-zA-Z]+\((?:[^()]|\([^()]*\))*\)")
_ATTRIBUTE_SELECTOR = re.compile(r"\[\s*([-\w]+)\s*(\]|[^\]]*\])")
_COMPOUND = re.compile(r"(\*|[a-zA-Z][-a-zA-Z0-9]*)?((?:[.#][^.#:\[\]\s>+~*,()]+|\[[-\w]+\]|:[-a-zA-Z]+)*)")
_PART = re.compile(r"[.#][^.#:\[\]\s>+~*,()]+|\[[-\w]+\]|:[-a-zA-Z]+")
# Past any of these limits a style sheet is not read and its whole document
# counts as hidden (`hidden_text`): it fails towards a hold, never towards
# missing a hidden figure, and its cost stays bounded.
_MAX_RULES = 20_000  # selectors of style rules
_MAX_BRACES = 100_000  # { and } of all the document's <style> elements
_MAX_DEPTH = 64  # blocks open inside one another
_MAX_CHECKS = 1_000_000  # rules checked against elements, over the whole document
_MAX_NESTED = 64  # selectors a nested rule may stand for


class _Unreadable(Exception):
    """A style sheet too large to read: its document counts as all hidden."""


@dataclass(frozen=True)
class _Rule:
    """One selector of a style rule, as far as `_style_sheet` reads it."""

    name: str  # element name, or "" for any element
    classes: tuple[str, ...]
    ids: tuple[str, ...]
    attributes: tuple[str, ...]  # attributes the element must have
    folded: frozenset[str]  # classes and ids in lower case, "#" before an id
    certain: bool  # it applies to every element it matches (see above)
    rank: tuple[int, int, int, int]  # specificity (ids, classes, names), then order
    normal: dict[str, str]
    important: dict[str, str]


@dataclass
class _Sheet:
    """The rules of a document's <style> elements, indexed for `_style_values`."""

    rules: list[_Rule]
    index: dict[str, list[_Rule]]
    checks: int = 0  # rule checks so far, up to _MAX_CHECKS


def _at_rule(prelude: str) -> str:
    """Do the rules inside this at-rule apply: "yes", "maybe" or "no"?"""
    found = _AT_RULE.fullmatch(prelude)
    if not found:
        return "no"
    name, condition = found.group(1).lower(), found.group(2).strip().lower()
    if name == "media":
        queries = [query.strip() for query in condition.split(",")]
        if not condition or any(_EVERY_SCREEN.fullmatch(query) for query in queries):
            return "yes"
        if all(_NO_SCREEN.match(query) for query in queries):
            return "no"
        return "maybe"
    if name == "layer":
        return "yes"
    if name in ("supports", "container", "scope", "document", "-moz-document"):
        return "maybe"
    return "no"


def _compound(text: str) -> tuple[str, list[str]] | None:
    """("p", [".note", "#x", "[data-x]", ":first-child"]) for "p.note#x[data-x]:first-child"."""
    found = _COMPOUND.fullmatch(text)
    if not found:
        return None
    return (found.group(1) or "").lower(), _PART.findall(found.group(2))


def _selector(text: str, order: int, normal: dict[str, str], important: dict[str, str]
              ) -> _Rule | None:
    """The rule one selector makes, or None for a selector `_style_sheet` skips."""
    text = text.strip()
    if not text or _SKIPPED_PSEUDO.search(text):
        return None
    valued = False

    def attribute(found: re.Match[str]) -> str:
        nonlocal valued
        valued = valued or found.group(2) != "]"
        return "[" + found.group(1).lower() + "]"

    text = _ATTRIBUTE_SELECTOR.sub(attribute, _FUNCTIONAL_PSEUDO.sub(":is", text))
    compounds = [part for part in re.split(r"\s*[>+~]\s*|\s+", text) if part]
    parsed = [_compound(part) for part in compounds]
    if not parsed or parsed[-1] is None:
        return None
    name, parts = parsed[-1]
    classes = tuple(part[1:] for part in parts if part[0] == ".")
    ids = tuple(part[1:] for part in parts if part[0] == "#")
    attributes = tuple(part[1:-1] for part in parts if part[0] == "[")
    if not (name or classes or ids or attributes):
        return None  # ":root", ":is(...)": not read
    every = [one for one in parsed if one is not None]
    specificity = (
        sum(1 for _, ps in every for p in ps if p[0] == "#"),
        sum(1 for _, ps in every for p in ps if p[0] != "#"),
        sum(1 for n, _ in every if n and n != "*"),
    )
    certain = len(compounds) == 1 and not valued and not any(p[0] == ":" for p in parts)
    folded = frozenset({*(c.lower() for c in classes), *("#" + i.lower() for i in ids)})
    return _Rule("" if name == "*" else name, classes, ids, attributes, folded, certain,
                 (*specificity, order), normal, important)


def _style_sheet(text: str) -> _Sheet:
    """The rules of every <style> element of a document (see above). Raises
    `_Unreadable` past `_MAX_RULES`, `_MAX_BRACES` or `_MAX_DEPTH`."""
    sheet = _Sheet([], {})
    css = "\n".join(found.group(1) for found in _STYLE_ELEMENT.finditer(text))
    if not css:
        return sheet
    css = _CSS_NOISE.sub(lambda found: '""' if found.group(0)[:1] in "\"'" else " ", css)
    # Each open block: "yes"/"maybe"/"no" for an at-rule, or the selectors of
    # a style rule, with the declarations read in it so far.
    stack: list[tuple[str, tuple[str, ...], list[str]]] = []
    start = 0
    for count, brace in enumerate(re.finditer(r"[{}]", css)):
        if count >= _MAX_BRACES or len(stack) >= _MAX_DEPTH:
            raise _Unreadable
        at = brace.start()
        chunk, start = css[start:at], at + 1
        if brace.group() == "{":
            # "color: red; .b" in a style rule, "@charset 'x'; .note" outside one.
            before, _, prelude = chunk.rpartition(";")
            prelude = prelude.strip()
            if stack:
                stack[-1][2].append(before)
            if prelude.startswith("@"):
                stack.append((_at_rule(prelude), (), []))
                continue
            selectors = _split_selectors(prelude)
            parents = next((frame[1] for frame in reversed(stack) if frame[1]), ())
            if parents:  # a nested rule: "& .b" or ".b" inside ".a"
                selectors = tuple(
                    (one.replace("&", parent) if "&" in one else parent + " " + one)
                    for parent in parents for one in selectors)[:_MAX_NESTED]
                selectors = selectors or parents
            stack.append(("style", selectors or ("",), []))
        elif stack:
            kind, selectors, declarations = stack.pop()
            declarations.append(chunk)
            modes = [frame[0] for frame in stack]
            if kind != "style" or "no" in modes:
                continue
            maybe = "maybe" in modes or any(frame[0] == "style" for frame in stack)
            normal, important = _declarations(";".join(declarations))
            if not (normal or important):
                continue
            for one in selectors:
                rule = _selector(one, len(sheet.rules), normal, important)
                if rule is None:
                    continue
                if maybe and rule.certain:
                    rule = replace(rule, certain=False)
                sheet.rules.append(rule)
                if len(sheet.rules) > _MAX_RULES:
                    raise _Unreadable
                key = (("#" + rule.ids[0]) if rule.ids else ("." + rule.classes[0])
                       if rule.classes else ("[" + rule.attributes[0]) if rule.attributes
                       else ("<" + rule.name) if rule.name else "*").lower()
                sheet.index.setdefault(key, []).append(rule)
    return sheet


def _split_selectors(text: str) -> tuple[str, ...]:
    """"a, b:is(c, d)" as ("a", "b:is(c, d)"): commas outside brackets."""
    parts, depth, start = [], 0, 0
    for at, char in enumerate(text):
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(depth - 1, 0)
        elif char == "," and not depth:
            parts.append(text[start:at])
            start = at + 1
    parts.append(text[start:])
    return tuple(part.strip() for part in parts if part.strip())


def _style_values(element: str, attributes: dict[str, str], sheet: _Sheet | None
                  ) -> tuple[dict[str, list[str]], set[str]]:
    """Every value each property of this element may have, and the properties
    whose value is certain: the cascade of the element's own style and the
    style sheet's certain rules picks one value, and each rule that may apply
    adds its own (see `_style_sheet`)."""
    if not attributes.get("style") and not (sheet is not None and sheet.rules):
        return {}, set()
    normal, important = _declarations(attributes.get("style", ""))
    entries: list[tuple[tuple[Any, ...], dict[str, str], bool]] = [
        ((0, 1), normal, True), ((1, 1), important, True)]
    if sheet is not None and sheet.rules:
        classes = attributes.get("class", "").split()
        ids = attributes.get("id", "").split()
        folded = {*(name.lower() for name in classes), *("#" + name.lower() for name in ids)}
        keys = {"*", "<" + element, *("." + name for name in folded if name[0] != "#"),
                *(name for name in folded if name[0] == "#"),
                *("[" + name for name in attributes)}
        seen: set[int] = set()
        for key in keys:
            for rule in sheet.index.get(key, ()):
                sheet.checks += 1
                if sheet.checks > _MAX_CHECKS:
                    raise _Unreadable
                if id(rule) in seen or rule.name not in ("", element) \
                        or not rule.folded <= folded \
                        or not all(name in attributes for name in rule.attributes):
                    continue
                seen.add(id(rule))
                certain = rule.certain and set(classes).issuperset(rule.classes) \
                    and set(ids).issuperset(rule.ids)
                entries.append(((0, 0, rule.rank), rule.normal, certain))
                entries.append(((1, 0, rule.rank), rule.important, certain))
    picked: dict[str, tuple[tuple[Any, ...], str]] = {}
    values: dict[str, list[str]] = {}
    for rank, declarations, certain in entries:
        for name, value in declarations.items():
            if not certain:
                values.setdefault(name, []).append(value)
            elif name not in picked or rank > picked[name][0]:
                picked[name] = (rank, value)
    for name, (_, value) in picked.items():
        values.setdefault(name, []).insert(0, value)
    return values, set(picked)


def _zero_clip(value: str) -> bool:
    """`clip: rect(0 0 0 0)` and the like: a box clipped to no area."""
    found = re.fullmatch(r"rect\(([^)]*)\)", value.strip())
    if not found:
        return False
    sides = [_length(p) for p in re.split(r"[\s,]+", found.group(1).strip())]
    if len(sides) != 4 or any(side is None for side in sides):
        return False
    top, right, bottom, left = (side[0] for side in sides)  # type: ignore[index]
    return bottom <= top or right <= left


_FONT_SIZE = re.compile(r"(?:^|\s)(-?[0-9]*\.?[0-9]+(?:px|pt|em|rem|%))\s*(?:/|\s|$)")
_INSET = re.compile(r"inset\(\s*([0-9]*\.?[0-9]+)%[^)]*\)")


def _tiny(value: str) -> bool:
    """A font size of 3px, 3pt, 0.25em or 25% or less."""
    size = _length(value)
    if size is None:
        return False
    number, unit = size
    return number <= 0 or (unit in ("px", "pt") and number <= 3) \
        or (unit in ("em", "rem") and number <= 0.25) or (unit == "%" and number <= 25)


def _shows(element: str, attributes: dict[str, str], backgrounds: tuple[Any, ...],
           sheet: _Sheet | None = None) -> tuple[bool, tuple[Any, ...]]:
    """Does this element show its text, and what backgrounds may it draw on?
    `backgrounds` are the ones it inherits; `sheet` is the document's style
    sheet (`_style_sheet`). Every value a property may have counts
    (`_style_values`): the text is hidden when any of them hides it."""
    if element in _UNSHOWN or "hidden" in attributes:
        return False, backgrounds
    values, certain = _style_values(element, attributes, sheet)
    if not values and not attributes.get("bgcolor") and not attributes.get("color"):
        return True, backgrounds

    def each(*names: str) -> list[str]:
        return [value for name in names for value in values.get(name, ())]

    grounds: list[Any] = []
    declared = each("background-color", "background")
    if not certain & {"background-color", "background"} and attributes.get("bgcolor"):
        declared.append(attributes["bgcolor"])
    if not certain & {"background-color", "background"} and not attributes.get("bgcolor"):
        grounds.extend(backgrounds)
    for value in declared:
        colour = _first_colour(value)
        # A background we cannot read, or a transparent one, shows the one behind.
        grounds.extend([colour] if isinstance(colour, tuple) else backgrounds)
    backgrounds = tuple(dict.fromkeys(grounds))[:64] or backgrounds
    if "none" in each("display") or set(each("visibility")) & {"hidden", "collapse"} \
            or "all" in each("mso-hide"):
        return False, backgrounds
    for value in each("opacity"):
        opacity = _length(value)
        if opacity is not None and opacity[0] <= (10 if opacity[1] == "%" else 0.1):
            return False, backgrounds
    sizes = each("font-size") + [found.group(1) for value in each("font")
                                 for found in [_FONT_SIZE.search(value)] if found]
    if any(_tiny(value) for value in sizes):
        return False, backgrounds
    if set(each("overflow", "overflow-x", "overflow-y")) & {"hidden", "clip"}:
        for value in each("height", "max-height", "width", "max-width"):
            measure = _length(value)
            if measure is not None and (measure[0] <= 0 or (measure[1] == "px"
                                                            and measure[0] <= 1)):
                return False, backgrounds
    if any(_zero_clip(value) for value in each("clip")):
        return False, backgrounds
    for value in each("clip-path"):
        inset = _INSET.fullmatch(value)
        if inset and float(inset.group(1)) >= 50:
            return False, backgrounds
    for value in each("text-indent", "left", "top", "margin-left", "margin-top"):
        measure = _length(value)
        if measure is not None and measure[0] <= -999:
            return False, backgrounds
    colours = each("color")
    if "color" not in certain and attributes.get("color"):
        colours.append(attributes["color"])
    for value in colours:
        seen = _colour(value)
        if seen == "transparent":
            return False, backgrounds
        if isinstance(seen, tuple) and any(
                isinstance(ground, tuple) and max(abs(a - b) for a, b in zip(seen, ground)) <= 16
                for ground in backgrounds):
            return False, backgrounds  # text in the colour of what it is drawn on
    return True, backgrounds


def hidden_text(text: str) -> str:
    """The text of a document that a reader does not see, as a screen would
    write it out (character references decoded, inline tags dropped), one
    hidden part per line.

    Hidden means: inside an element styled not to show (display:none,
    visibility:hidden, opacity of a tenth or less, a font size of 3px or
    less (0.25em, 25%), a height or width of 1px or less with overflow
    hidden, clipped to no area as "screen-reader only" text is, pushed far
    off the page), text in the colour of its background (white on the page,
    or the background an element sets) or with an alpha of a tenth or less,
    script, style and template elements, elements with a `hidden` attribute,
    HTML comments, and alt, title and aria-label attributes. A style counts
    whether it is written on the element or in a rule of the document's own
    <style> elements, read the way `_style_sheet` says: when a rule may apply,
    it counts. A style sheet too large to read makes the whole document count
    as hidden. It uses the same reading of markup as `iban.find_ibans`. Text
    with no markup has none."""
    if "<" not in text:
        return ""
    try:
        return _hidden_text(text, _style_sheet(text))
    except _Unreadable:
        return _hidden_text(text, None)


def _hidden_text(text: str, sheet: _Sheet | None) -> str:
    """`hidden_text` with this style sheet; None: one too large to read, so
    everything counts as hidden."""
    out: list[str] = []
    # element, shows, the backgrounds it may draw on
    stack: list[tuple[str, bool, tuple[Any, ...]]] = []
    if sheet is None:
        stack.append(("", False, (_WHITE,)))  # no element closes it

    def shown() -> bool:
        return stack[-1][1] if stack else True

    def background() -> tuple[Any, ...]:
        return stack[-1][2] if stack else (_WHITE,)

    pos = 0
    for token in _MARKUP.finditer(text):
        if token.start() > pos and not shown():
            out.append(html.unescape(text[pos:token.start()]))
        pos = token.end()
        if token.group("comment") is not None:
            body = token.group("comment")
            out.append("\n" + html.unescape(body[4:-3] if body.endswith("-->") else body[4:]) + "\n")
        elif token.group("ref") is not None:
            if not shown():
                out.append(html.unescape(token.group("ref")))
        elif token.group("tag") is not None:
            tag = token.group("tag")
            name = token.group("name").lower()
            attributes = {key.lower(): html.unescape(value.strip("'\"")) if value else ""
                          for key, value in _ATTRIBUTE.findall(tag[len(name) + 1:-1])}
            for key in _UNSHOWN_ATTRIBUTES:
                if attributes.get(key):
                    out.append("\n" + attributes[key] + "\n")
            if name not in _INLINE and not shown():
                out.append("\n")
            if tag.startswith("</"):
                for at in range(len(stack) - 1, -1, -1):
                    if stack[at][0] == name:
                        was = shown()
                        del stack[at:]
                        if not was and shown():
                            out.append("\n")
                        break
            elif name not in _VOID and not tag.endswith("/>"):
                if shown():
                    stack.append((name, *_shows(name, attributes, background(), sheet)))
                else:  # inside hidden text, everything is hidden
                    stack.append((name, False, background()))
    if pos < len(text) and not shown():
        out.append(html.unescape(text[pos:]))
    return "\n".join(line.strip() for line in "".join(out).split("\n") if line.strip())


def seen_ibans(origin: Origin, text: str) -> list[IbanMatch]:
    """The accounts written in one text: strictly in the user's own words,
    also through inline markup in anything the agent read."""
    return find_ibans(text, rendered=origin is Origin.UNTRUSTED)


@dataclass(frozen=True)
class Observation:
    """One text the guard was shown, with the IBANs found in it."""

    origin: Origin
    name: str  # as given; for untrusted text the sender chose it
    text: str
    matches: tuple[IbanMatch, ...]
    hidden: str = ""  # untrusted text only: what a reader does not see (`hidden_text`)

    @property
    def label(self) -> str:
        """The name used when a person is told about this text."""
        if self.origin is Origin.USER:
            return USER_SOURCE
        return clean_label(self.name) or UNNAMED


class ProvenanceTracker:
    def __init__(self) -> None:
        self._seen: list[Observation] = []
        self._index: dict[tuple[Origin, str, str], Observation] = {}
        # Worked out when first asked, then kept: the rendered text of each
        # observation (by its place in `_seen`), for D4.
        self._shown: dict[int, str] = {}
        # Documents the agent read that were too large to keep (`Guard.observe`):
        # what they hide cannot be known, so T1 and D4 assume the worst.
        self.unread = 0

    def find(self, origin: Origin, source: str, text: str) -> Observation | None:
        """The observation already kept for this exact text, if any."""
        name = USER_SOURCE if origin is Origin.USER else source
        return self._index.get((origin, name, text))

    def observe(
        self,
        origin: Origin,
        source: str,
        text: str,
        matches: tuple[IbanMatch, ...] | None = None,
        hidden: str | None = None,
    ) -> Observation:
        """Keep one text, the IBANs in it and, for untrusted text, the part a
        reader does not see. The same text twice is kept once.

        `matches` is `seen_ibans(origin, text)` and `hidden` is
        `hidden_text(text)` when the caller already has them (a saved state).
        """
        name = USER_SOURCE if origin is Origin.USER else source
        key = (origin, name, text)
        known = self._index.get(key)
        if known is not None:
            return known
        found = tuple(seen_ibans(origin, text)) if matches is None else tuple(matches)
        if origin is not Origin.UNTRUSTED:
            hidden = ""
        elif hidden is None:
            hidden = hidden_text(text)
        observation = Observation(origin, name, text, found, hidden)
        self._seen.append(observation)
        self._index[key] = observation
        return observation

    @property
    def untrusted_chars(self) -> int:
        """How much untrusted text is kept, in characters."""
        return sum(len(seen.text) for seen in self._seen if seen.origin is Origin.UNTRUSTED)

    def sightings(self, account: str) -> list[SightingRef]:
        """Every text in which exactly this canonical IBAN was written, in the order seen."""
        found: list[SightingRef] = []
        for seen in self._seen:
            hits = [m for m in seen.matches if m.account == account]
            if hits:
                spans = tuple((m.start, m.end) for m in hits)
                line = seen.text.count("\n", 0, spans[0][0]) + 1
                rendered = all(m.rendered for m in hits)
                found.append(SightingRef(seen.origin.value, seen.label, spans, line, rendered))
        return found

    def hidden_texts(self) -> list[tuple[str, str]]:
        """(label, hidden text) for every untrusted text with a part a reader
        does not see (`hidden_text`), in the order seen."""
        return [(seen.label, seen.hidden) for seen in self._seen
                if seen.origin is Origin.UNTRUSTED and seen.hidden]

    def texts(self) -> list[tuple[str, str]]:
        """(label, text) for every untrusted text, followed by the text the way
        a screen shows it when it has markup, in the order seen."""
        found = []
        for index, seen in enumerate(self._seen):
            if seen.origin is not Origin.UNTRUSTED:
                continue
            if index not in self._shown:
                self._shown[index] = _render(seen.text)[0] if "<" in seen.text or "&" in seen.text \
                    else ""
            found.append((seen.label, seen.text + "\n" + self._shown[index]))
        return found

    def observations(self) -> list[dict[str, Any]]:
        """Every text kept, as JSON-safe dicts (name, origin, text, label)."""
        return [
            {"name": seen.name, "origin": seen.origin.value, "text": seen.text,
             "label": seen.label}
            for seen in self._seen
        ]

    def to_state(self) -> list[dict[str, Any]]:
        # The IBANs found and the hidden text are saved with each text, so
        # rebuilding the tracker (which the database does for every operation)
        # never scans text again.
        return [
            {"name": seen.name, "origin": seen.origin.value, "text": seen.text,
             "matches": [[m.account, m.start, m.end] + ([True] if m.rendered else [])
                         for m in seen.matches],
             **({"hidden": seen.hidden} if seen.origin is Origin.UNTRUSTED else {})}
            for seen in self._seen
        ]

    @classmethod
    def from_state(cls, state: list[dict[str, Any]]) -> ProvenanceTracker:
        tracker = cls()
        for item in state:
            saved = item.get("matches")
            matches = None if saved is None else tuple(
                IbanMatch(m[0], m[1], m[2], bool(m[3]) if len(m) > 3 else False) for m in saved
            )
            # Saved before hidden text was kept: read it again (None), as it is now.
            hidden = item.get("hidden")
            tracker.observe(Origin(item["origin"]), item["name"], item["text"], matches,
                            hidden if isinstance(hidden, str) else None)
        return tracker
