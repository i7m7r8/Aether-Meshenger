#!/usr/bin/env python3
"""Touch-target exclusivity guard for the Slint UI (slice15).

The Rust audit in ui_error_app proves every interactive element
has a nominal >=48px hit area. Nominal is not exclusive: a 36px
cell expanded to a centred 48px hit area steals a strip from a
neighbour whose pitch (cell + spacing) is under 48px, and the
later sibling wins that strip -- a wrong-target tap. This guard
proves exclusivity for every pair it can measure:

* layout siblings (and for-loop repeats of one cell) whose cell
  sizes are explicit or known component sizes: expansion of
  both sides must fit in the spacing between them;
* an expanding cell next to an interactive cell of unknown size
  (e.g. the message bubble): its expansion must fit the spacing;
* absolutely positioned siblings with explicit x/width;
* a Flickable whose explicit height is under 48px must not
  contain an expanded hit area (the viewport clips it);
* every BottomSheet caller must contain a scrollable region
  that can shrink under the sheet height cap (a Flickable or
  ListView with vertical-stretch), so the cap can never clip
  content unreachable. A fixed-height horizontal Flickable
  (the emoji category tabs) does not count: the emoji sheet
  passes through its vertical-stretch ListView grid;
* brace/paren/bracket balance of both Slint sources (the tree
  parser must never silently absorb an unbalanced edit).

Mutually exclusive conditional siblings (``selection-active``
vs ``!selection-active``) are not a pair. A conditional cell
(``cond ? 48px : 30px``) is measured at its smaller branch:
that branch has the largest expansion. Cells whose size is
content-derived and expanding cannot be measured statically;
they are counted and reported, never silently claimed
exclusive. (The five slice15 pairs -- safety banner, media /
story stages, whiteboard canvas -- were pinned with
min-height: 48px, so the count is now 0; chips were never
among them, their min-width already made them measurable.)

Wired as check 11 of tools/check-feature-guard.sh (the CI
feature-guard job, ~2s). The mutant suite
(tools/test_check_touch_targets.py) re-parses the 1.2MB
app.slint per mutant and is manual/nightly, not per-push.

Exit 0 = pass, 1 = overlap/clip failure, 2 = parse error.
Standalone: python3 tools/check_touch_targets.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "crates/aether-app/ui/app.slint"
COMPONENTS = ROOT / "crates/aether-app/ui/components.slint"
MIN = 48.0

# Known component cell sizes (components.slint). Width/height
# None = derived from an instance property handled below.
COMPONENT_SIZE = {
    "IconButton": (48.0, 48.0),
    "ActionRow": (None, 52.0),
    "NavItem": (None, 60.0),
    "VolumeSlider": (None, 48.0),
    "Avatar": ("size", "size"),
    "CallButton": ("size+8", "size"),
}
INTERACTIVE_COMPONENTS = set(COMPONENT_SIZE)


def blank(text):
    """Blank comments and strings, preserving length/newlines."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif text.startswith("/*", i):
            while i < n and not text.startswith("*/", i):
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            for _ in range(2):
                if i < n:
                    out[i] = " "
                    i += 1
        elif text[i] == '"':
            out[i] = " "
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    out[i] = " "
                    i += 1
                if i < n and text[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


def balance_errors(name, text):
    """Brace/paren/bracket balance with line attribution."""
    blanked = blank(text)
    pairs = {"{": "}", "(": ")", "[": "]"}
    stack = []
    line = 1
    errors = []
    for ch in blanked:
        if ch == "\n":
            line += 1
        elif ch in pairs:
            stack.append((ch, line))
        elif ch in pairs.values():
            if not stack or pairs[stack[-1][0]] != ch:
                errors.append(f"{name}:{line} unmatched {ch!r}")
                return errors
            stack.pop()
    for ch, opened in stack:
        errors.append(f"{name}:{opened} unclosed {ch!r}")
    return errors


class Node:
    __slots__ = ("name", "parent", "line", "props", "children", "header")

    def __init__(self, name, parent, line, header=""):
        self.name, self.parent, self.line = name, parent, line
        self.props, self.children, self.header = {}, [], header


def parse(text):
    blanked = blank(text)
    nodes = [Node("ROOT", None, 1)]
    stack = [0]
    last, line = 0, 1
    for pos, ch in enumerate(blanked):
        if ch == "\n":
            line += 1
        elif ch == "{":
            header = blanked[last:pos].strip()
            if "=>" in header:
                name = "callback"
            else:
                toks = [t for t in re.split(r"[^A-Za-z0-9\-]+", header) if t]
                name = toks[-1] if toks else "?"
                if "component" in toks:
                    idx = toks.index("component")
                    name = "component:" + (toks[idx + 1] if idx + 1 < len(toks) else "?")
            parent = stack[-1]
            nodes.append(Node(name, parent, line, header))
            nodes[parent].children.append(len(nodes) - 1)
            stack.append(len(nodes) - 1)
            last = pos + 1
        elif ch == "}":
            if len(stack) > 1:
                stack.pop()
            last = pos + 1
        elif ch == ";":
            stmt = blanked[last:pos].strip()
            if ":" in stmt:
                key, value = stmt.split(":", 1)
                key = key.strip()
                if re.fullmatch(r"[A-Za-z0-9\-]+", key):
                    nodes[stack[-1]].props.setdefault(
                        key, " ".join(value.split()))
            last = pos + 1
    return nodes


def px(expr):
    if expr is None:
        return None
    m = re.fullmatch(r"([\d.]+)px", expr.strip())
    return float(m.group(1)) if m else None


def condition(node):
    """The `if ...:` guard of a conditional element, if any."""
    m = re.search(r"\bif\s+(.+):\s*[A-Za-z]", node.header, re.S)
    return " ".join(m.group(1).split()) if m else None


def exclusive(a, b):
    """True when two conditional siblings can never coexist."""
    ca, cb = condition(a), condition(b)
    if not ca or not cb:
        return False
    # X && ... vs !X (selection-active vs !selection-active,
    # msg.is-mine vs !msg.is-mine).
    for cond, other in ((ca, cb), (cb, ca)):
        for tok in re.findall(r"!?\s*[\w.\-]+", cond):
            tok = tok.strip()
            if tok and not tok.startswith("!") and f"!{tok}" in other.replace(" ", ""):
                return True
            if tok.startswith("!") and tok[1:] in re.findall(r"[\w.\-]+", other) \
                    and f"!{tok[1:]}" not in other.replace(" ", ""):
                return True
    # var == "a" vs var == "b" / var != "" (strings are blanked,
    # so literals compare as empty; only the operator shape is
    # usable -- handled by the token rule above for !var).
    return False


def touch_child(nodes, node):
    for c in node.children:
        if nodes[c].name in ("TouchArea", "GestureArea"):
            return nodes[c]
    return None


def has_descendant_touch(nodes, node):
    return any(nodes[c].name in ("TouchArea", "GestureArea")
               or has_descendant_touch(nodes, nodes[c])
               for c in node.children)


def interactive(nodes, node):
    if node.name == "TextInput":
        return True
    if node.name in INTERACTIVE_COMPONENTS:
        if node.name == "Avatar":
            return node.props.get("clickable") == "true"
        return True
    return touch_child(nodes, node) is not None or \
        has_descendant_touch(nodes, node)


def cell_size(nodes, node, dim):
    """(cell, hit) in px, or (None, None) when unmeasurable.
    Hit exceeds cell only for a centred Math.max expansion or a
    clickable Avatar."""
    idx = 0 if dim == "width" else 1
    cell = px(node.props.get(dim))
    if cell is None and node.name in COMPONENT_SIZE:
        spec = COMPONENT_SIZE[node.name][idx]
        if isinstance(spec, float):
            cell = spec
        elif spec == "size":
            cell = px(node.props.get("size")) or 48.0
        elif spec == "size+8":
            cell = (px(node.props.get("size")) or 64.0) + 8.0
    if cell is None:
        # min-width/min-height 48: layout cell is at least the
        # hit area, so expansion is zero and neighbours are safe.
        minimum = px(node.props.get(f"min-{dim}"))
        if minimum is not None and minimum >= MIN:
            cell = minimum
    if cell is None:
        # Conditional 48-or-absent cell (swatch rows): present
        # cells are 48, absent cells take no space.
        expr = node.props.get(dim, "")
        m = re.fullmatch(r".+\?\s*48px\s*:\s*0px", expr)
        if m:
            cell = 48.0
        else:
            # Conditional literal branches (security line
            # 48px/30px): the smaller branch expands most, so
            # it is the worst case for neighbour steal.
            m = re.fullmatch(r".+\?\s*([\d.]+)px\s*:\s*([\d.]+)px",
                             expr)
            if m:
                cell = min(float(m.group(1)), float(m.group(2)))
    if cell is None:
        return None, None
    hit = cell
    touch = touch_child(nodes, node)
    if touch is not None and \
            touch.props.get(dim) == f"Math.max(parent.{dim}, 48px)":
        hit = max(cell, MIN)
    if node.name == "Avatar" and node.props.get("clickable") == "true":
        hit = max(cell, MIN)
    return cell, hit


def check_source(name, text):
    failures = []
    unmeasured = 0
    nodes = parse(text)
    for node in nodes:
        if node.name not in ("HorizontalLayout", "VerticalLayout"):
            continue
        dim = "width" if node.name == "HorizontalLayout" else "height"
        spacing = px(node.props.get("spacing")) or 0.0
        kids = [nodes[c] for c in node.children if nodes[c].name != "callback"]
        cells = [k if interactive(nodes, k) else None for k in kids]
        pairs = list(zip(cells, cells[1:]))
        # for-loop cell repeats against itself.
        for k in kids:
            if re.search(r"\bfor\b", k.header) and interactive(nodes, k):
                pairs.append((k, k))
        for a, b in pairs:
            if a is None or b is None:
                continue
            if a is not b and exclusive(a, b):
                continue
            ca, ha = cell_size(nodes, a, dim)
            cb, hb = cell_size(nodes, b, dim)
            if ca is None and cb is None:
                # Neither measurable: overlap needs an expansion
                # on at least one side; without one, hit = cell
                # and layout cells never overlap.
                expanding = any(
                    (t := touch_child(nodes, k)) is not None and
                    t.props.get(dim) == f"Math.max(parent.{dim}, 48px)"
                    for k in (a, b))
                if expanding:
                    unmeasured += 1
                continue
            # One side unmeasurable: it does not expand (text
            # chip / bubble), so the measured side's expansion
            # alone must fit the spacing. An unmeasurable
            # expanding chip is counted, not claimed.
            exp_a = (ha - ca) / 2 if ca is not None else 0.0
            exp_b = (hb - cb) / 2 if cb is not None else 0.0
            if ca is None or cb is None:
                unknown = a if ca is None else b
                touch = touch_child(nodes, unknown)
                if touch is not None and touch.props.get(dim) == \
                        f"Math.max(parent.{dim}, 48px)":
                    unmeasured += 1
                    continue
            overlap = exp_a + exp_b - spacing
            if overlap > 0:
                failures.append(
                    f"{name}:{a.line}/{b.line} {dim} hit areas overlap "
                    f"{overlap:g}px (cells {ca}/{cb}, spacing {spacing:g}) "
                    f"-- wrong-target strip")
    # Flickable clip: explicit height under the floor clips any
    # expanded hit area inside to the viewport height.
    for node in nodes:
        if node.name == "Flickable":
            h = px(node.props.get("height"))
            if h is not None and h < MIN and _has_expanded(nodes, node):
                failures.append(
                    f"{name}:{node.line} Flickable height {h:g}px clips "
                    f"expanded 48px hit areas inside")
        if node.name == "BottomSheet" and not _has_scrollable(nodes, node):
            failures.append(
                f"{name}:{node.line} BottomSheet without a "
                f"vertical-stretch Flickable/ListView: "
                f"height cap can clip content unreachable")
    failures += _absolute_pairs(name, nodes)
    return failures, unmeasured


def _has_scrollable(nodes, node):
    """A Flickable/ListView that can shrink under a height cap:
    vertical-stretch set (and non-zero). A fixed-height
    horizontal tab Flickable inside the sheet is not the
    content scroll region and must not satisfy this."""
    for c in node.children:
        child = nodes[c]
        if child.name in ("Flickable", "ListView") and \
                child.props.get("vertical-stretch") not in (None, "0"):
            return True
        if _has_scrollable(nodes, child):
            return True
    return False


def _has_expanded(nodes, node):
    for c in node.children:
        child = nodes[c]
        if child.name in ("TouchArea", "GestureArea") and any(
                child.props.get(d) == f"Math.max(parent.{d}, 48px)"
                for d in ("width", "height")):
            return True
        if _has_expanded(nodes, child):
            return True
    return False


def _x_interval(nodes, node):
    """Hit interval [lo, hi] as (offset, from_right) or None.
    Only explicit small cells with constant or parent.width-N
    x are measurable (composer pill buttons)."""
    width = px(node.props.get("width"))
    if width is None or width > 96:
        return None
    x = node.props.get("x", "")
    m = re.fullmatch(r"([\d.]+)px", x)
    if m:
        lo, from_right = float(m.group(1)), False
    else:
        m = re.fullmatch(r"parent\.width - ([\d.]+)px", x)
        if not m:
            return None
        lo, from_right = -float(m.group(1)), True
    cell, hit = cell_size(nodes, node, "width")
    exp = (hit - cell) / 2 if cell is not None else 0.0
    return (lo - exp, lo + width + exp, from_right)


def _absolute_pairs(name, nodes):
    failures = []
    for node in nodes:
        kids = [nodes[c] for c in node.children
                if nodes[c].name != "callback" and interactive(nodes, nodes[c])]
        measured = [(k, _x_interval(nodes, k)) for k in kids]
        measured = [(k, iv) for k, iv in measured if iv]
        for i, (a, ia) in enumerate(measured):
            for b, ib in measured[i + 1:]:
                if ia[2] != ib[2] or exclusive(a, b):
                    continue
                overlap = min(ia[1], ib[1]) - max(ia[0], ib[0])
                if overlap > 0:
                    failures.append(
                        f"{name}:{a.line}/{b.line} absolute hit areas "
                        f"overlap {overlap:g}px -- wrong-target strip")
    return failures


def check(app_text, components_text):
    errors = balance_errors("app.slint", app_text) + \
        balance_errors("components.slint", components_text)
    if errors:
        return errors, True, 0
    failures, unmeasured = check_source("app.slint", app_text)
    more, un2 = check_source("components.slint", components_text)
    return failures + more, False, unmeasured + un2


def main():
    try:
        app_text = APP.read_text()
        components_text = COMPONENTS.read_text()
    except OSError as exc:
        print(f"touch guard: cannot read UI files: {exc}")
        return 2
    failures, tooling, unmeasured = check(app_text, components_text)
    if failures:
        for failure in failures:
            print(f"TOUCH FAIL: {failure}")
        return 2 if tooling else 1
    print(f"touch guard OK (48px hit areas exclusive where measurable; "
          f"{unmeasured} pairs unmeasured, device check owed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
