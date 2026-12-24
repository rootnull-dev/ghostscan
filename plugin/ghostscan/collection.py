"""Reviews several projects in one folder, one by one. Each keeps its own report and verdict."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from . import model as m
from .archive import SUPPORTED, ArchiveError
from .cache import Store
from .coverage import COMPLETE, _PACKED, of as coverage_of
from .engine import Options
from .walk import SKIP_DIRS

MAX_ITEMS, MAX_DEPTH, MAX_FOLDERS = 100, 6, 20_000
_PROJECT = ("package.json", "pyproject.toml", "setup.py", "Cargo.toml", "go.mod")
_MCP = (".mcp.json", "mcp.json", "claude_desktop_config.json")
# Where assistants load a person's own skills from, below the home folder or a project.
SKILL_HOMES = (".claude/skills", ".agents/skills", ".codex/skills", ".cursor/skills", ".gemini/skills")


@dataclass
class Item:
    name: str               # path inside the collection
    path: str
    kind: str               # "skill", "plugin", "project", "MCP settings" or "archive"
    review: Optional[m.Assessment] = None
    problem: str = ""       # why there is no review


@dataclass
class Collection:
    name: str
    items: List[Item] = field(default_factory=list)
    unsupported: List[Tuple[str, str]] = field(default_factory=list)     # (name, why)
    loose: int = 0          # files that belong to no project here
    cut: bool = False       # more was there than GhostScan looks through
    duration_ms: int = 0

    @property
    def reviewed(self) -> List[Item]:
        return [i for i in self.items if i.review]

    @property
    def incomplete(self) -> List[Item]:
        return [i for i in self.reviewed if i.review and coverage_of(i.review).state != COMPLETE]


def _kind(folder: str, names: List[str]) -> str:
    if "SKILL.md" in names:
        return "skill"
    if os.path.isfile(os.path.join(folder, ".claude-plugin", "plugin.json")):
        return "plugin"
    return "project" if any(n in names for n in _PROJECT) else ""


def discover(root: str) -> Collection:
    """Finds projects by name only. The folder itself is the collection, so it is never an item."""
    root = os.path.realpath(root)
    found = Collection(os.path.basename(root) or root)
    seen = 0
    for current, dirs, names in os.walk(root, followlinks=False):
        seen += 1
        rel = os.path.relpath(current, root).replace(os.sep, "/")
        depth = 0 if rel == "." else rel.count("/") + 1
        if seen > MAX_FOLDERS or len(found.items) >= MAX_ITEMS:
            found.cut = True
            break
        kind = _kind(current, names) if depth else ""
        if kind:
            found.items.append(Item(rel, current, kind))
            dirs[:] = []
            continue
        prefix = "" if rel == "." else rel + "/"
        keep = []
        for name in sorted(dirs):
            full = os.path.join(current, name)
            if os.path.islink(full):
                found.unsupported.append((prefix + name, "a link to another folder"))
            elif name != ".git" and name not in SKIP_DIRS:
                keep.append(name)
        if depth >= MAX_DEPTH and keep:
            found.cut, keep = True, []
        dirs[:] = keep
        for name in sorted(names):
            full = os.path.join(current, name)
            if os.path.islink(full) or not os.path.isfile(full):
                found.unsupported.append((prefix + name, "a link or special file"))
            elif name in _MCP:
                found.items.append(Item(prefix + name, full, "MCP settings"))
            elif SUPPORTED.search(name):
                found.items.append(Item(prefix + name, full, "archive"))
            elif _PACKED.search(name):
                found.unsupported.append((prefix + name, "a packed file GhostScan cannot open"))
            else:
                found.loose += 1
    if len(found.items) > MAX_ITEMS:
        found.items, found.cut = found.items[:MAX_ITEMS], True
    return found


def installed(cwd: str) -> List[Item]:
    """Skills in the folders that assistants load from. Looks at names only."""
    out, taken = [], set()
    for base, label in ((os.path.expanduser("~"), "~"), (cwd, ".")):
        for home in SKILL_HOMES:
            folder = os.path.join(base, *home.split("/"))
            try:
                names = sorted(os.listdir(folder))
            except OSError:
                continue
            for name in names:
                path = os.path.join(folder, name)
                real = os.path.realpath(path)
                if os.path.isfile(os.path.join(path, "SKILL.md")) and real not in taken:
                    taken.add(real)
                    out.append(Item("%s/%s/%s" % (label, home, name), path, "skill"))
    return out


def run(found: Collection, store: Store, options: Options, use_cache: bool = True,
        progress: Optional[Callable[[Item, int, int], None]] = None) -> Collection:
    """`options.budget` is for all items together."""
    from .service import review, review_archive
    from .shell import house
    start = time.monotonic()
    for number, item in enumerate(found.items, 1):
        left = options.budget - (time.monotonic() - start)
        if left < 1:
            item.problem = "the time for this collection was used up"
            continue
        if progress:
            progress(item, number, len(found.items))
        each = Options(options.mode, options.online, options.external, left)
        try:
            if item.kind == "archive":
                item.review = review_archive(item.path, store, each, use_cache=use_cache)
            else:
                item.review = review(item.path, store, each, use_cache=use_cache, place=(house(item.path) or ("", ""))[1])
        except ArchiveError as error:
            item.problem = str(error)
        except OSError:
            item.problem = "it could not be read"
    found.duration_ms = int((time.monotonic() - start) * 1000)
    order = (m.HIGH_RISK, m.CAUTION, m.INCONCLUSIVE, m.LOW_RISK)
    found.items.sort(key=lambda i: (order.index(i.review.verdict) if i.review else 2, i.name))
    first = next((i.review for i in found.items if i.review), None)
    if first:
        try:
            store.latest(first.id)          # "the last review" is then the one that matters most
        except OSError:
            pass
    return found
