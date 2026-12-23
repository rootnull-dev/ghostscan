"""One call that every front end uses: settings, cache, engines, history."""
from __future__ import annotations

import os
import time
from typing import Any, List, Mapping, Optional, Set

from . import model as m
from .cache import Store, cache_key, cacheable
from .compare import inventory
from .engine import Engine, Options, Progress, assess
from .walk import Tree

MODES = ("local", "smart", "explain")
RESPONSES = ("notify", "ask", "strict")
_YES, _NO = ("true", "1", "yes", "on"), ("false", "0", "no", "off")


class Settings:
    """Values come from Claude Code's own plugin options, never from inspected files."""

    def __init__(self, env: Mapping[str, str]):
        def option(name: str, default: str) -> str:
            return (env.get("CLAUDE_PLUGIN_OPTION_" + name.upper()) or default).strip().lower()

        mode, response = option("mode", "smart"), option("response", "ask")
        self.problems: List[str] = []       # values that were not understood, so the default is used
        for name, value, known in (("mode", mode, MODES), ("response", response, RESPONSES),
                                   ("auto_review", option("auto_review", "true"), _YES + _NO),
                                   ("online_advisories", option("online_advisories", "false"), _YES + _NO)):
            if value not in known:
                self.problems.append(name)
        self.mode = mode if mode in MODES else "smart"
        self.response = response if response in RESPONSES else "ask"
        self.auto_review = option("auto_review", "true") not in _NO
        self.online = option("online_advisories", "false") in _YES


def engines() -> List[Engine]:
    from . import adapters, checks
    return checks.load() + adapters.load()


def review(target: str, store: Store, options: Optional[Options] = None,
           progress: Optional[Progress] = None, use_cache: bool = True, place: str = "") -> m.Assessment:
    options = options or Options()
    start = time.monotonic()
    tree = Tree(target, start + options.budget, place)
    active = engines()
    key = cache_key(tree.fingerprint, active, options) if tree.cacheable else ""
    if key and use_cache:
        hit = store.lookup(key)
        if hit and hit.artifact.path == _shown(tree.root):
            hit.duration_ms = int((time.monotonic() - start) * 1000)
            hit.mode = options.mode
            try:
                store.latest(hit.id)
                store.mark(hit, m.REVIEWED)
            except OSError:
                pass            # only the history is affected
            return hit
    packages: Set[str] = set()
    a = assess(target, active, options, progress, tree, packages)
    a.duration_ms = int((time.monotonic() - start) * 1000)
    try:
        store.save(a, key if key and cacheable(a) else "", inventory(tree, packages))
    except OSError:
        a.limitations.append("This report could not be saved, so it will not appear in history.")
    return a


def _shown(root: str) -> Any:
    from .sanitize import redact, visible
    return visible(redact(os.path.realpath(root)))
