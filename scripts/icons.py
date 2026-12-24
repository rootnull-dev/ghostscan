#!/usr/bin/env python3
"""Developer tool: draw GhostScan's icon family and verdict labels.

    python3 scripts/icons.py            write assets/icons/*.svg and assets/readme/verdict-*.svg
    python3 scripts/icons.py --check    say which files differ from what this script draws

Every shape and letter is an original path on a 24 unit grid: 1.75 wide strokes with round ends. No fonts,
scripts, images or gradients. The dark tile keeps the contrast on light and dark pages.
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SURFACE, BORDER, PRIMARY = "#121618", "#30383C", "#F5F7F6"
GHOST, WARNING, CRITICAL, UNKNOWN = "#B6FF50", "#FFB84D", "#FF626B", "#94A3B8"

FRAME = "M3 7.5V5a2 2 0 0 1 2-2h2.5M16.5 3H19a2 2 0 0 1 2 2v2.5M21 16.5V19a2 2 0 0 1-2 2h-2.5M7.5 21H5a2 2 0 0 1-2-2v-2.5"
LENS = "M16.5 19.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M19 18.5l2.5 2.5"

# name: (title, colour, neutral strokes, coloured strokes)
ICONS = {
    # Verdicts: the shape inside carries the meaning, colour only repeats it.
    "low-observed-risk": ("Low observed risk", GHOST, "", FRAME + "M8 9.5h8M8 14.5h8"),
    "caution": ("Caution", WARNING, "", FRAME + "M12 7v6M12 17v.01"),
    "high-risk": ("High risk", CRITICAL, "", "M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3zM7.5 12h9"),
    "inconclusive": ("Inconclusive", UNKNOWN, "", FRAME + "M9.5 9.2a2.6 2.6 0 1 1 3.9 2.3c-.9.5-1.4 1-1.4 2M12 17v.01"),
    # Everything else: neutral outline, one coloured detail.
    "permissions": ("Permissions", GHOST, "M7.5 20a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9M10.8 12.2L20 3", "M16.5 6.5l3 3M7.5 15.5v.01"),
    "coverage": ("Coverage", GHOST, "M4 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1M15 3h5a1 1 0 0 1 1 1v5"
                 "a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1M4 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1",
                 "M14 16v-1a1 1 0 0 1 1-1h1M19 14h1a1 1 0 0 1 1 1v1M21 19v1a1 1 0 0 1-1 1h-1M16 21h-1a1 1 0 0 1-1-1v-1"),
    "history": ("History", GHOST, "M4.2 8A9 9 0 1 1 3 12.5M3.5 3.5V8H8", "M12 7.5V12l3 2"),
    "updates": ("Updates", GHOST, "M7.5 20V4M3.5 8l4-4 4 4", "M16.5 4v16M12.5 16l4 4 4-4"),
    "privacy": ("Privacy", GHOST, "M6 10.5h12a2 2 0 0 1 2 2V19a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6.5a2 2 0 0 1 2-2M7.5 10.5V7.5a4.5 4.5 0 0 1 9 0v3",
                "M12 14.5V17"),
    "settings": ("Settings", GHOST, "M3 7h9M18 7h3M3 17h3M12 17h9", "M15 9.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5M9 19.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5"),
    "documentation": ("Documentation", GHOST, "M12 6.5C10.5 5 8 4 3 4v14.5c5 0 7.5 1 9 2.5 1.5-1.5 4-2.5 9-2.5V4c-5 0-7.5 1-9 2.5", "M12 6.5V21"),
    "file-review": ("File review", GHOST, "M9.5 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v1.5M12 3v5h5M7 12h3", LENS),
    "repository-review": ("Repository review", GHOST, "M6 7a2 2 0 1 0 0-4 2 2 0 0 0 0 4M6 21a2 2 0 1 0 0-4 2 2 0 0 0 0 4M6 7v10M17 7a2 2 0 1 0 0-4 "
                          "2 2 0 0 0 0 4M17 7c0 2.5-1.5 3-4 3H9.5a3.5 3.5 0 0 0-3.5 3.5", LENS),
    "engine-status": ("Engine status", GHOST, "M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2", "M6.5 12H9l2-4 2.5 8 1.5-4H17.5"),
}

# Capital letters, 10 wide and 14 high, in the plain geometric manner of the wordmark.
LETTERS = {
    "A": "M0 14L5 0l5 14M1.8 9h6.4", "B": "M0 0v14h6a3.8 3.8 0 0 0 0-7.6H0M0 0h5.5a3.2 3.2 0 0 1 0 6.4",
    "C": "M9.5 2.5A5.5 7 0 0 0 5 0C2 0 0 3 0 7s2 7 5 7a5.5 7 0 0 0 4.5-2.5", "D": "M0 0v14h4c3.5 0 6-2.5 6-7s-2.5-7-6-7z",
    "E": "M9 0H0v14h9M0 7h7.5", "G": "M9.5 2.5A5.5 7 0 0 0 5 0C2 0 0 3 0 7s2 7 5 7 5-2 5-6H6", "H": "M0 0v14M10 0v14M0 7h10",
    "I": "M0 0v14", "K": "M0 0v14M9 0L0 8.5M3.5 5.5L9.5 14", "L": "M0 0v14h8.5", "N": "M0 14V0l10 14V0",
    "O": "M5 0c3 0 5 3 5 7s-2 7-5 7-5-3-5-7 2-7 5-7", "R": "M0 14V0h5.5a3.8 3.8 0 0 1 0 7.6H0M5.5 7.6L9.5 14",
    "S": "M9 2.3C8.2.8 6.8 0 5 0 2.4 0 .6 1.4.6 3.5.6 8 9.6 6 9.6 10.5 9.6 12.6 7.7 14 5 14c-2.3 0-4.1-1-5-2.8",
    "T": "M0 0h10M5 0v14", "U": "M0 0v9a5 5 0 0 0 10 0V0", "V": "M0 0l5 14L10 0", "W": "M0 0l3.5 14L7 3l3.5 11L14 0",
}
WIDTH = {"I": 0, "W": 14, "L": 8.5, "E": 9, "K": 9.5, "R": 9.5}
VERDICTS = (("low", "LOW OBSERVED RISK", "low-observed-risk"), ("caution", "CAUTION", "caution"),
            ("high", "HIGH RISK", "high-risk"), ("inconclusive", "INCONCLUSIVE", "inconclusive"))


def _strokes(path, color, width="1.75"):
    return '<path d="%s" fill="none" stroke="%s" stroke-width="%s" stroke-linecap="round" stroke-linejoin="round"/>' % (
        path, color, width) if path else ""


def _svg(width, height, title, body):
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="t">\n'
            '<title id="t">%s</title>\n<rect x=".5" y=".5" width="%d" height="%d" rx="9" fill="%s" stroke="%s"/>\n%s\n</svg>\n' % (
                width, height, width, height, title, width - 1, height - 1, SURFACE, BORDER, body))


def icon(name):
    title, color, neutral, marked = ICONS[name]
    return _svg(48, 48, title, '<g transform="translate(8.4 8.4) scale(1.3)">%s%s</g>' % (
        _strokes(neutral, PRIMARY), _strokes(marked, color)))


def verdict(words, name):
    _title, color, _neutral, marked = ICONS[name]
    x, letters = 0.0, []
    for ch in words:
        if ch == " ":
            x += 7
            continue
        letters.append('<g transform="translate(%.1f 0)">%s</g>' % (x, _strokes(LETTERS[ch], color, "2")))
        x += WIDTH.get(ch, 10) + 4.5
    body = '<g transform="translate(11 9.5) scale(.875)">%s</g>\n<g transform="translate(46 14) scale(.86)">%s</g>'
    return _svg(260, 40, words, body % (_strokes(marked, color, "2"), "".join(letters)))


def files():
    out = {"assets/icons/%s.svg" % name: icon(name) for name in ICONS}
    out.update({"assets/readme/verdict-%s.svg" % short: verdict(words, name) for short, words, name in VERDICTS})
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true")
    wrong = []
    check = parser.parse_args().check
    for name, text in files().items():
        path = os.path.join(ROOT, *name.split("/"))
        if check:
            if not os.path.isfile(path) or open(path, encoding="utf-8").read() != text:
                wrong.append(name)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)
    print("\n".join(["differs: " + name for name in wrong] or ["%d files %s" % (len(files()), "match" if check else "written")]))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
