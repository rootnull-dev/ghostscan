"""The GHOSTSCAN wordmark, drawn by hand after assets/ghostscan.svg.

Shared geometry: open wide G, S as bent bars, A as a bare chevron, N as an arch, and the O as
a magnifying lens with a detection point and a short handle.

slant  pure ASCII italics; doubles as the fallback when the terminal has no Unicode
block  solid strokes leaning half a column per row; the default, because its weight reads at
       a glance and it uses only block characters that practically every terminal font has
line   thin strokes, the closest to the SVG but faint at small font sizes
"""
from __future__ import annotations

from typing import Optional, Sequence, Tuple

from .. import __version__
from .style import Style, cell_width

TAGLINE = "See what others miss."
DEFAULT = "block"
WIDE, COMPACT = 100, 60

Art = Sequence[Tuple[str, str]]     # one (GHOST, SCAN) pair per row

_SLANT = (
    ("    _______               ______    _______  _______   ", "_______   _______             _______"),
    (r"   /          /      /  /       \  /            /     ", r"/         /         /\        /       /"),
    ("  /    ___   /______/  /    o   / /______      /     ", r"/______   /         /  \      /       /"),
    (" /       /  /      /  /        /        /     /            ", r"/  /         /    \    /       /"),
    (r"/_______/  /      /   \_______/  ______/     /      ", r"______/  /_______  /      \  /       /"),
    (r"                              \\", ""),
)
_BLOCK = (
    ("   ▄███████  ██     ██   ▄█████▄    ▄███████  ████████   ", "▄███████   ▄███████     ▄█▄       ▄█████▄"),
    (" ▐█▌        ▐█▌    ▐█▌ ▐█▌    ▐█▌ ▐█▌           ▐█▌    ", "▐█▌        ▐█▌          ▐█▌▐█▌    ▐█▌    ▐█▌"),
    (" ██   ▄▄▄▄  █████████  ██  ●  ██   ▀█████▄      ██      ", "▀█████▄   ██          ██   ██    ██     ██"),
    ("▐█▌    ▐█▌ ▐█▌    ▐█▌ ▐█▌    ▐█▌        ▐█▌    ▐█▌           ", "▐█▌ ▐█▌        ▐█▌    ▐█▌  ▐█▌    ▐█▌"),
    (" ▀███████  ██     ██   ▀█████▀   ███████▀      ██     ", "███████▀    ▀███████ ██       ██  ██     ██"),
    ("                             ▀█▄", ""),
)
_LINE = (
    ("╭────────  ╷       ╷  ╭───────╮  ╭────────  ────┬────  ", "╭────────  ╭────────      ╱╲      ╭───────╮"),
    ("│          │       │  │       │  │              │      ", "│          │             ╱  ╲     │       │"),
    ("│    ───╮  ├───────┤  │   ●   │  ╰───────╮      │      ", "╰───────╮  │            ╱    ╲    │       │"),
    ("│       │  │       │  │       │          │      │              ", "│  │           ╱      ╲   │       │"),
    ("╰───────╯  ╵       ╵  ╰───────╯  ────────╯      ╵      ", "────────╯  ╰────────  ╱        ╲  ╵       ╵"),
    ("                               ╲", ""),
)
_COMPACT = (
    ("▄▀▀▀▀ █   █ ▄▀▀▀▄  ▄▀▀▀▀ ▀▀█▀▀ ", "▄▀▀▀▀ ▄▀▀▀▀   ▄▀▄   ▄▀▀▀▄"),
    ("█ ▀▀█ █▀▀▀█ █ ● █  ▀▀▀▀▄   █   ", "▀▀▀▀▄ █      ▄▀ ▀▄  █   █"),
    ("▀▄▄▄█ █   █ ▀▄▄▄▀▄ ▄▄▄▄▀   █   ", "▄▄▄▄▀ ▀▄▄▄▄ ▄▀   ▀▄ █   █"),
)
VARIANTS = {"slant": (_SLANT, "o"), "block": (_BLOCK, "\u25cf"), "line": (_LINE, "\u25cf")}


def wordmark(style: Style) -> str:
    """The name as plain text, for a report heading."""
    return style.paint("Ghost", "ghost", True) + style.paint("Scan", "scan", True)


def banner(style: Style, variant: Optional[str] = None) -> str:
    """The largest form that fits: wide art, compact art, spaced letters or plain text."""
    if variant is not None and variant not in VARIANTS:
        raise ValueError("unknown banner %r; choose from %s" % (variant, ", ".join(VARIANTS)))
    version = "v" + __version__
    if style.width < COMPACT:
        return "%s %s\n%s" % (wordmark(style), style.paint(version, "muted"),
                              style.paint(TAGLINE, "muted"))
    if style.width >= WIDE:
        art, dot = VARIANTS[(variant or DEFAULT) if style.unicode else "slant"]
    elif style.unicode:
        art, dot = _COMPACT, "\u25cf"
    else:
        art, dot = (("G H (o) S T  ", "S C A N"),), "o"
    rows = [_paint_ghost(ghost, dot, style) + style.paint(scan, "scan") for ghost, scan in art]
    span = max(cell_width(ghost + scan) for ghost, scan in art)
    gap = " " * max(3, span - len(TAGLINE) - len(version))
    return "\n".join(rows + ["", style.paint(TAGLINE, "muted") + gap + style.paint(version, "muted")])


def _paint_ghost(row: str, dot: str, style: Style) -> str:
    before, found, after = row.partition(dot)
    return (style.paint(before, "ghost") + style.paint(found, "scan", True)
            + style.paint(after, "ghost"))
