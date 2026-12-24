"""Terminal capabilities and the GhostScan palette. The only module that writes color codes."""
from __future__ import annotations

import os
import unicodedata
from typing import List, Mapping, Optional

from ..sanitize import visible

NO_COLOR, COLOR_256, TRUECOLOR = 0, 8, 24   # bits per color
MIN_WIDTH, DEFAULT_WIDTH, MAX_TEXT = 40, 80, 88

PALETTE = {
    "ghost": (0xF5, 0xF7, 0xF6),
    "scan": (0xB6, 0xFF, 0x50),
    "success": (0xB6, 0xFF, 0x50),
    "warning": (0xFF, 0xB8, 0x4D),
    "critical": (0xFF, 0x62, 0x6B),
    "unknown": (0x94, 0xA3, 0xB8),
    "muted": (0x9C, 0xA9, 0xAE),
}
# Too pale to read on a white terminal; the words carry the meaning anyway.
_DARK_ONLY = ("ghost", "scan", "success", "warning")

# Everything the reports and banners may print; if one fails, all fall back to ASCII.
_PROBE = "\u2500\u2502\u256d\u2571\u2588\u2584\u2580\u2590\u258c\u25cf\u280b\u2026"
_ASCII = str.maketrans({"\u2026": "...", "\u2013": "-", "\u2014": "-", "\u2018": "'",
                        "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00d7": "x"})


def cell_width(text: str) -> int:
    """Terminal columns, not characters: CJK and emoji take two, accents none."""
    if text.isascii():
        return len(text)
    total = 0
    for ch in text:
        if unicodedata.category(ch) in ("Mn", "Me"):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return total


def nearest_256(rgb) -> int:
    """Closest entry of the xterm cube or its gray ramp."""
    steps = (0, 95, 135, 175, 215, 255)
    cube = [min(range(6), key=lambda i: abs(steps[i] - c)) for c in rgb]
    gray = max(0, min(23, round((sum(rgb) / 3 - 8) / 10)))

    def distance(candidate):
        return sum((a - b) ** 2 for a, b in zip(rgb, candidate))

    if distance([8 + 10 * gray] * 3) < distance([steps[i] for i in cube]):
        return 232 + gray
    return 16 + 36 * cube[0] + 6 * cube[1] + cube[2]


class Style:
    def __init__(self, color: int = NO_COLOR, unicode: bool = True, width: int = DEFAULT_WIDTH,
                 light: bool = False):
        self.color = TRUECOLOR if color is True else int(color)
        self.unicode = unicode
        self.width = max(MIN_WIDTH, width)
        self.light = light                      # light background: white text would vanish
        self.text_width = min(self.width, MAX_TEXT)

    @classmethod
    def detect(cls, stream, env: Optional[Mapping[str, str]] = None) -> "Style":
        env = os.environ if env is None else env
        background = env.get("COLORFGBG", "").rsplit(";", 1)[-1]
        return cls(_color(stream, env), _unicode(stream), _width(stream, env),
                   background in ("7", "15"))

    def paint(self, text: str, color: str = "", bold: bool = False) -> str:
        if not text or self.color == NO_COLOR:
            return text
        codes: List[str] = ["1"] if bold else []
        if color and not (color in _DARK_ONLY and self.light):
            rgb = PALETTE[color]
            codes.append("38;2;%d;%d;%d" % rgb if self.color == TRUECOLOR
                         else "38;5;%d" % nearest_256(rgb))
        return "\x1b[%sm%s\x1b[0m" % (";".join(codes), text) if codes else text

    def text(self, value) -> str:
        """Dynamic text, made inert and printable in this terminal."""
        value = visible(str(value))
        if self.unicode:
            return value
        return value.translate(_ASCII).encode("ascii", "backslashreplace").decode("ascii")


def _is_tty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def _color(stream, env: Mapping[str, str]) -> int:
    forced = env.get("FORCE_COLOR", "")
    if env.get("NO_COLOR") or env.get("TERM") == "dumb" or forced in ("0", "false"):
        return NO_COLOR
    if not forced and not _is_tty(stream):
        return NO_COLOR
    if forced == "3" or env.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return TRUECOLOR
    return COLOR_256


def _unicode(stream) -> bool:
    try:
        _PROBE.encode(getattr(stream, "encoding", None) or "ascii")
        return True
    except (LookupError, UnicodeError):
        return False


def _width(stream, env: Mapping[str, str]) -> int:
    columns = env.get("COLUMNS", "")
    if columns.isdigit() and int(columns) > 0:
        return int(columns)
    try:
        return os.get_terminal_size(stream.fileno()).columns or DEFAULT_WIDTH
    except (AttributeError, OSError, ValueError):   # a pipe, a file or an in-memory stream
        return DEFAULT_WIDTH
