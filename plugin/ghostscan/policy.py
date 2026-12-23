"""Deterministic merging and verdicts. No model output is ever an input here."""
from __future__ import annotations

from typing import Dict, List, Set, Tuple

from . import model as m
from .sanitize import clean, label
from .walk import Tree

_SEV = {name: rank for rank, name in enumerate(m.SEVERITIES)}
_CONF = {name: rank for rank, name in enumerate(m.CONFIDENCES)}


def _rank(f: m.Finding) -> Tuple[int, int, str, int]:
    return (_SEV[f.severity], _CONF[f.confidence], f.path, f.line)


def _where(f: m.Finding) -> str:
    return "%s:%d" % (f.path, f.line) if f.line else f.path


def merge(findings: List[m.Finding]) -> List[m.Finding]:
    """Two passes: same concern at the same place (several engines), then the same
    rule in several places. Agreement never raises severity."""
    by_place: Dict[Tuple, m.Finding] = {}
    for f in sorted(findings, key=_rank):
        key = (f.topic or f.rule, f.path, f.line)
        first = by_place.get(key)
        if first is None:
            by_place[key] = f
            continue
        if f.engine == first.engine and (f.rule, f.title) != (first.rule, first.title):
            by_place.setdefault(key + (f.rule, f.title), f)     # one engine, two concerns
            continue
        if f.engine != first.engine and f.engine not in first.also:
            first.also.append(f.engine)
        first.refs += [r for r in f.refs if r not in first.refs]

    by_rule: Dict[Tuple, m.Finding] = {}
    for f in by_place.values():
        # An advisory names one package, so two of them are two concerns.
        key = (f.rule, f.severity, f.confidence, f.title if f.category == "advisory" else "")
        first = by_rule.get(key)
        if first is None:
            by_rule[key] = f
            continue
        first.occurrences += 1
        if len(first.locations) < 10 and f.path:
            first.locations.append(_where(f))
        first.also += [e for e in f.also if e not in first.also]
    return sorted(by_rule.values(), key=_rank)


def conclude(a: m.Assessment, tree: Tree, core: Set[str], gaps_hit: List[str]) -> None:
    a.findings = merge([f for e in a.engines for f in e.findings])
    a.counts = {s: sum(1 for f in a.findings if f.severity == s) for s in m.SEVERITIES}
    a.limitations = _limitations(a, tree) + [clean(text, 200) for text in gaps_hit[:8]]

    gaps = [e for e in a.engines if e.id in core
            and e.status in (m.FAILED, m.INCONCLUSIVE, m.SKIPPED, m.UNAVAILABLE)]
    unread = list(tree.unreadable) + [
        f.rel for f in tree.files if f.truncated and f.runs and not f.binary]
    a.partial = bool(tree.truncated or gaps or unread or gaps_hit or tree.unproven)
    completed = [e for e in a.engines if e.status == m.COMPLETED]
    serious = [f for f in a.findings
               if f.severity in ("critical", "high") and f.confidence != "low"]
    review = [f for f in a.findings if f.severity in ("critical", "high", "medium")]

    if serious:
        a.verdict = m.HIGH_RISK
        a.reason = "%s serious concern%s found. Most serious: %s." % (
            _count(serious), _s(serious), serious[0].title)
        a.action = "Do not install or run this until the evidence has been reviewed."
    elif review:
        a.verdict = m.CAUTION
        a.reason = "%s item%s to review. First: %s." % (
            _count(review), _s(review), review[0].title)
        a.action = "Read the reported concern%s before proceeding." % _s(review)
    elif not tree.files or not completed or tree.truncated or a.partial:
        a.verdict = m.INCONCLUSIVE
        if not tree.files:
            a.reason = "There were no readable files to assess."
        elif tree.truncated:
            a.reason = "The assessment stopped before every file was covered."
        elif not completed:
            a.reason = "No check could be completed."
        elif gaps:
            a.reason = "Required checks did not finish: %s." % ", ".join(e.name for e in gaps)
        elif unread:
            a.reason = "%s file%s that could matter could not be read in full, such as %s." % (
                _count(unread), _s(unread), label(unread[0]))
        elif tree.unproven:
            a.reason = "Installed packages in %s came with this folder or were added later; there is no Git " \
                       "record to tell, and they were not read." % label(tree.unproven[0])
        else:
            a.reason = "Part of this could not be checked: %s" % clean(gaps_hit[0], 160)
        a.action = "Treat this as unreviewed. Fix the gap and scan again, or review it by hand."
    else:
        a.verdict = m.LOW_RISK
        a.reason = "The completed checks found no significant concerns."
        a.action = "Proceed if you trust the source. This is not a guarantee of safety."


def _limitations(a: m.Assessment, tree: Tree) -> List[str]:
    out = ["Nothing was run, so runtime behavior was not evaluated."]
    if tree.truncated:
        out.append("Not every file was covered: a file or time limit was reached.")
    if tree.skipped_dirs:
        out.append("Installed dependencies and caches were not inspected: %d folder%s, such as %s." % (
            len(tree.skipped_dirs), _s(tree.skipped_dirs), label(tree.skipped_dirs[0])))
    if tree.unreadable:
        out.append("%d file%s or folder%s could not be read." % (
            len(tree.unreadable), _s(tree.unreadable), _s(tree.unreadable)))
    if a.unsupported:
        out.append("Not opened: %s." % ", ".join(
            "%d %s%s" % (n, kind, "" if n == 1 else "s") for kind, n in sorted(a.unsupported.items())))
    big = sum(1 for f in tree.files if f.truncated and not f.binary)
    if big:
        out.append("%d large text file%s only partly inspected." % (
            big, " was" if big == 1 else "s were"))
    for e in a.engines:
        if e.status in (m.FAILED, m.INCONCLUSIVE):
            out.append("%s did not finish." % e.name)
    if a.dependencies and not any(e.status == m.COMPLETED and "advisor" in e.capability.lower() for e in a.engines) \
            and any(t in a.artifact.types for t in ("python", "javascript", "rust", "go", "ruby", "php", "java")):
        out.append("Dependencies were not compared with known security advisories.")
    return out


def _count(items: List) -> str:
    words = ("No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine")
    return words[len(items)] if len(items) < len(words) else str(len(items))


def _s(items: List) -> str:
    return "" if len(items) == 1 else "s"
