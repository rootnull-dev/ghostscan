"""Ghost Diff: what changed between two saved reviews of the same thing.

Works from history alone. A finding counts as resolved only when the check that reported it ran
again and read the same place. What a different scanner or rule version explains is kept apart.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from . import coverage, model as m

MAX_FILES = 20_000                     # larger folders are compared without a file list


def inventory(tree, packages: Set[str]) -> Dict[str, Any]:
    """File names with short content fingerprints, and package names. No file content."""
    from .sanitize import clean, redact, visible
    out: Dict[str, Any] = {"packages": sorted({clean(p, 100) for p in packages})[:5000],
                           "cut": bool(tree.truncated), "unread": [visible(redact(p)) for p in tree.unreadable[:200]]}
    if len(tree.files) <= MAX_FILES:
        every = " ".join(f.rel for f in tree.files)
        plain = every.isascii() and every.isprintable() and redact(every) == every      # nearly always
        out["files"] = {f.rel if plain else visible(redact(f.rel)): f.digest + ("+" if f.truncated else "")
                        for f in tree.files}
    return out


@dataclass
class Change:
    title: str
    severity: str
    where: str = ""                    # the first place
    places: int = 1


@dataclass
class Diff:
    old: m.Assessment
    new: m.Assessment
    same_content: bool = False
    added: Optional[List[str]] = None            # None: not recorded, so not known
    removed: Optional[List[str]] = None
    modified: Optional[List[str]] = None
    packages_added: Optional[List[str]] = None
    packages_removed: Optional[List[str]] = None
    appeared: List[Change] = field(default_factory=list)
    resolved: List[Change] = field(default_factory=list)
    unchanged: List[Change] = field(default_factory=list)
    not_rechecked: List[Change] = field(default_factory=list)   # gone, but nobody looked again
    by_rules: List[Change] = field(default_factory=list)        # new only because GhostScan or a scanner changed
    dropped_by_rules: List[Change] = field(default_factory=list)
    access: List[Tuple[str, str, str]] = field(default_factory=list)       # name, before, now
    checks: List[Tuple[str, str, str]] = field(default_factory=list)       # name, before, now
    notes: List[str] = field(default_factory=list)

    @property
    def anything(self) -> bool:
        return bool(self.appeared or self.resolved or self.not_rechecked or self.by_rules or self.dropped_by_rules
                    or self.access or self.added or self.removed or self.modified or self.checks
                    or self.packages_added or self.packages_removed or self.old.verdict != self.new.verdict)


def same_artifact(a: m.Assessment, b: m.Assessment) -> bool:
    """The same folder, or a copy of the same repository. A name alone proves nothing."""
    one, two = a.artifact, b.artifact
    if one.source and two.source and one.source != two.source or one.place != two.place:
        return False
    return one.path == two.path or bool(one.source and one.source == two.source)


def compatible(a: m.Assessment, b: m.Assessment) -> bool:
    return a.schema_version.split(".")[0] == b.schema_version.split(".")[0]


def previous(store, a: m.Assessment, older_only: bool = False, nearest: bool = False
             ) -> Tuple[Optional[m.Assessment], str]:
    """(the review to compare with, or why there is none). Prefers the last one with other content,
    unless `nearest` asks for the one just before."""
    from .cache import KEEP_REPORTS
    reports = store.history(KEEP_REPORTS)
    if older_only:
        at = next((i for i, r in enumerate(reports) if r.id == a.id), -1)
        reports = reports[at + 1:]
    same = [r for r in reports if r.id != a.id and same_artifact(r, a)]
    if not same:
        return None, "This is the first saved review of %s." % ("this folder" if not a.artifact.source else "this repository")
    usable = [r for r in same if compatible(r, a)]
    if not usable:
        return None, "The earlier review was saved in a format this version of GhostScan cannot compare."
    changed = [] if nearest else [r for r in usable if r.artifact.fingerprint != a.artifact.fingerprint]
    return (changed or usable)[0], ""


Key = Tuple[str, str]                                  # (rule, title for an advisory or "")


def _findings(a: m.Assessment) -> Dict[Tuple[Key, str], m.Finding]:
    """Every (concern, file) pair that any engine reported."""
    out: Dict[Tuple[Key, str], m.Finding] = {}
    for f in [f for e in a.engines for f in e.findings] or a.findings:
        out.setdefault(((f.rule, f.title if f.category == "advisory" else ""), f.path), f)
    return out


def _grouped(found: List[Tuple[Tuple[Key, str], m.Finding]]) -> List[Change]:
    out: Dict[Key, Change] = {}
    rank = {name: n for n, name in enumerate(m.SEVERITIES)}
    for (key, _path), f in sorted(found, key=lambda pair: (rank.get(pair[1].severity, 9), pair[1].path)):
        if key in out:
            out[key].places += 1
        else:
            out[key] = Change(f.title, f.severity, "%s:%d" % (f.path, f.line) if f.path and f.line else f.path)
    return list(out.values())


def compare(old: m.Assessment, new: m.Assessment, before: Optional[Dict[str, Any]] = None,
            after: Optional[Dict[str, Any]] = None) -> Diff:
    diff = Diff(old, new, bool(old.artifact.fingerprint) and old.artifact.fingerprint == new.artifact.fingerprint)
    before, after = before or {}, after or {}
    was, now = before.get("files"), after.get("files")
    if isinstance(was, dict) and isinstance(now, dict) and not before.get("cut") and not after.get("cut"):
        diff.added = sorted(set(now) - set(was))
        diff.removed = sorted(set(was) - set(now))
        diff.modified = sorted(p for p in set(now) & set(was) if now[p] != was[p])
    elif diff.same_content:
        diff.added, diff.removed, diff.modified = [], [], []
    else:
        diff.notes.append("The file lists of both reviews are not available, so changed files could not be counted.")
    if isinstance(before.get("packages"), list) and isinstance(after.get("packages"), list) \
            and _ran(old, "ghost.deps") and _ran(new, "ghost.deps"):
        diff.packages_added = sorted(set(after["packages"]) - set(before["packages"]))
        diff.packages_removed = sorted(set(before["packages"]) - set(after["packages"]))

    newer_rules = _rule_changes(old, new, diff)
    unread = set(after.get("unread") or ())

    def untouched(path: str) -> bool:
        if diff.same_content:
            return True
        return isinstance(was, dict) and isinstance(now, dict) and bool(was.get(path)) and was.get(path) == now.get(path)

    left, right = _findings(old), _findings(new)
    buckets: Dict[str, List] = {name: [] for name in (
        "appeared", "resolved", "unchanged", "not_rechecked", "by_rules", "dropped_by_rules")}
    for pair, f in right.items():
        if pair in left:
            buckets["unchanged"].append((pair, f))
        elif not _ran(old, f.engine):
            buckets["by_rules"].append((pair, f))
        elif untouched(f.path) and (f.engine in newer_rules or f.category == "advisory"):
            buckets["by_rules"].append((pair, f))
        else:
            buckets["appeared"].append((pair, f))
    for pair, f in left.items():
        if pair in right:
            continue
        partly = isinstance(now, dict) and str(now.get(f.path, "")).endswith("+")
        if not _ran(new, f.engine) or after.get("cut") or partly \
                or any(f.path == u or f.path.startswith(u + "/") for u in unread):
            buckets["not_rechecked"].append((pair, f))
        elif untouched(f.path) and (f.engine in newer_rules or f.category == "advisory"):
            buckets["dropped_by_rules"].append((pair, f))
        elif f.engine in newer_rules and not isinstance(now, dict):
            buckets["not_rechecked"].append((pair, f))      # cannot tell which of the two it was
        else:
            buckets["resolved"].append((pair, f))
    for name, found in buckets.items():
        setattr(diff, name, _grouped(found))

    states = {c.id: c.state for c in old.capabilities}
    if states and new.capabilities and set(states) != {c.id for c in new.capabilities}:
        states = {}             # grouped differently, so a difference would say nothing about the project
        diff.notes.append("The earlier review sorted permissions differently, so they were not compared.")
    diff.access = [(c.name, states[c.id], c.state) for c in new.capabilities
                   if c.id in states and states[c.id] != c.state]
    if new.capabilities and not old.capabilities:
        diff.notes.append("The earlier review was made before GhostScan recorded permissions.")
    ran = {e.id: e for e in old.engines}
    for e in new.engines:
        if e.id in ran and ran[e.id].status != e.status:
            diff.checks.append((e.name, _words(ran[e.id].status), _words(e.status)))
    one, two = coverage.of(old).state, coverage.of(new).state
    if one != two:
        diff.checks.append(("Overall coverage", one.lower(), two.lower()))
    return diff


def _words(status: str) -> str:
    return status.lower().replace("_", " ")


def _ran(a: m.Assessment, engine: str) -> bool:
    return any(e.id == engine and e.status == m.COMPLETED for e in a.engines)


def _rule_changes(old: m.Assessment, new: m.Assessment, diff: Diff) -> Set[str]:
    """Engines whose own version changed; a new GhostScan or policy counts for every built-in check."""
    ours = old.ghostscan_version != new.ghostscan_version or old.policy_version != new.policy_version
    versions = {e.id: e.version for e in old.engines if e.status == m.COMPLETED}
    out = {e.id for e in new.engines if e.status == m.COMPLETED and e.id in versions
           and (ours and not e.external or versions[e.id] != e.version)}
    if old.ghostscan_version != new.ghostscan_version:
        diff.notes.append("GhostScan itself was updated, from %s to %s." % (
            old.ghostscan_version or "an unknown version", new.ghostscan_version))
    elif old.policy_version != new.policy_version:
        diff.notes.append("GhostScan's rules changed, from version %s to %s." % (old.policy_version, new.policy_version))
    names = [e.name for e in new.engines if e.external and e.id in out]
    if names:
        diff.notes.append("Updated since then: %s." % ", ".join(names))
    return out


def revision(a: m.Assessment) -> str:
    """A short name for the reviewed version: the commit, or the start of the content fingerprint."""
    if re.fullmatch(r"[0-9a-f]{40,64}", a.artifact.commit or ""):
        return a.artifact.commit[:7]
    return "content " + a.artifact.fingerprint[:7] if a.artifact.fingerprint else "not recorded"


def between(store, a: m.Assessment, older_only: bool = False, nearest: bool = False) -> Tuple[Optional[Diff], str]:
    old, why = previous(store, a, older_only, nearest)
    if old is None:
        return None, why
    return compare(old, a, store.inventory(old.id), store.inventory(a.id)), ""
