"""Layout shared by every report: wrapping by terminal columns, two-column fields, state rows."""
from __future__ import annotations

from typing import List

from .. import __version__
from ..sanitize import clean
from .banner import TAGLINE, wordmark
from .style import Style, cell_width


def _cut(word: str, width: int) -> int:
    """How many characters of `word` fit in `width` columns, at least one."""
    used = 0
    for index, ch in enumerate(word):
        used += cell_width(ch)
        if used > width:
            return max(1, index)
    return len(word)


def wrap(text: str, width: int) -> List[str]:
    """Like textwrap, but counts terminal columns and splits words that cannot fit."""
    lines, line, used = [], "", 0
    for word in text.split():
        size = cell_width(word)
        if line and used + 1 + size > width:
            lines.append(line)
            line, used = "", 0
        while size > width:
            cut = _cut(word, width)
            lines.append(word[:cut])
            size -= cell_width(word[:cut])
            word = word[cut:]
        if word:
            used += size + (1 if line else 0)
            line = line + " " + word if line else word
    return lines + [line] if line or not lines else lines


class Page:
    def __init__(self, style: Style, width: int):
        self.style = style
        self.width = min(style.text_width, width)
        self.lines: List[str] = []

    def add(self, line: str = "") -> None:
        self.lines.append(line)

    def para(self, text, first: str = "", rest: str = "", color: str = "", bold: bool = False,
             mark: bool = False) -> None:
        """Wrapped text. `first` is a plain prefix, painted too when it is an icon (`mark`);
        later lines align under it."""
        rest = rest or " " * cell_width(first)
        head = self.style.paint(first, color, bold) if mark else first
        for i, line in enumerate(wrap(self.style.text(text), self.width - cell_width(rest))):
            self.add((head if i == 0 else rest) + self.style.paint(line, color, bold))

    def field(self, name: str, text, indent: int = 0, column: int = 14) -> None:
        if not text:
            return
        pad = " " * indent
        if self.width < 56:                     # no room for two columns
            self.para("%s: %s" % (name, text), pad, pad + "  ")
            return
        lines = wrap(self.style.text(text), self.width - indent - column)
        self.add(pad + self.style.paint(name.ljust(column), "muted") + lines[0])
        for line in lines[1:]:
            self.add(pad + " " * column + line)

    def row(self, icon: str, name: str, state: str, color: str) -> None:
        """Icon, name and a right-aligned state; the state drops to its own line if cramped."""
        mark = self.style.icon(icon).ljust(5)
        room = self.width - 5 - cell_width(state) - 2
        lines = wrap(self.style.text(name), self.width - 5)
        if len(lines) > 1 or cell_width(lines[0]) > room:
            for i, line in enumerate(lines):
                self.add((self.style.paint(mark, color) if i == 0 else " " * 5) + line)
            self.add(" " * (self.width - cell_width(state)) + self.style.paint(state, color, True))
            return
        gap = " " * (room + 2 - cell_width(lines[0]))
        self.add(self.style.paint(mark, color) + lines[0] + gap + self.style.paint(state, color, True))

    def heading(self, text: str) -> None:
        self.add()
        self.add(self.style.paint(text, "", True))

    def rule(self) -> None:
        self.add(self.style.paint(self.style.rule(self.width), "muted"))

    def brand(self, version: str = "", title: str = "") -> None:
        version = self.style.text("v" + clean(version or __version__, 20))
        self.add(wordmark(self.style) + " " * (self.width - 9 - cell_width(version))
                 + self.style.paint(version, "muted"))
        self.add(self.style.paint(title or TAGLINE, "" if title else "muted", bool(title)))
        self.rule()

    def done(self) -> str:
        return "\n".join(line.rstrip() for line in self.lines)


def plural(count: int, noun: str) -> str:
    return "%s %s%s" % (format(count, ","), noun, "" if count == 1 else "s")


def duration(ms: int) -> str:
    if ms < 1000:
        return "%d ms" % ms
    if ms < 60000:
        return "%.1f s" % (ms / 1000)
    return "%d min %d s" % divmod(ms // 1000, 60)


def size(count: int) -> str:
    for unit, scale in (("MB", 1 << 20), ("KB", 1 << 10)):
        if count >= scale:
            return "%.1f %s" % (count / scale, unit)
    return plural(count, "byte")
