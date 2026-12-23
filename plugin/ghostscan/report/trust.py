"""Report sections about trust: possible access, coverage, what changed, and whether GhostScan works."""
from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from .. import model as m
from ..capabilities import MEANS, concerns
from ..compare import Change, Diff, revision
from ..coverage import COMPLETE, NONE, Coverage, of as coverage_of
from ..sanitize import clean
from .page import Page, plural
from .style import Style

WIDTH = 72
ACCESS_LOOK = {m.UNEXPECTED: ("high", "critical"), m.REVIEW_REQUIRED: ("warning", "warning"),
               m.EXPECTED: ("done", "success"), m.UNKNOWN: ("unknown", "muted"), m.NOT_ASSESSED: ("na", "muted")}
STATIC_ONLY = "Read from the files, not observed: nothing was run."


def _words(state: str) -> str:
    return state.capitalize()


# -- Ghost Permissions ------------------------------------------------------------------
def access_rows(page: Page, caps: Sequence[m.Capability], evidence: bool) -> None:
    for c in caps:
        icon, color = ACCESS_LOOK.get(c.state, ("unknown", "muted"))
        page.row(icon, c.name, _words(c.state), color)
        if evidence and c.state != m.UNKNOWN:
            where = " (%s)" % (c.path + (":%d" % c.line if c.line else "")) if c.path else ""
            page.para(c.basis + where, " " * 5, color="muted")


def permissions(a: m.Assessment, style: Style) -> str:
    page = Page(style, WIDTH)
    page.brand(a.ghostscan_version, "PERMISSION REVIEW")
    page.field("Reviewed", a.artifact.name)
    page.add()
    if not a.capabilities:
        page.para("This review was saved before GhostScan recorded permissions. Review the folder again to see them.")
        return page.done()
    access_rows(page, a.capabilities, True)
    page.heading("WHAT THIS MEANS")
    for state, text in ((m.EXPECTED, "the project openly declares it, and nothing found speaks against it."),
                        (m.REVIEW_REQUIRED, "something points to it that the project does not declare. Often harmless."),
                        (m.UNEXPECTED, "serious evidence was found. Look at the finding before going on."),
                        (m.UNKNOWN, "no sign was seen, which does not prove there is none."),
                        (m.NOT_ASSESSED, "the check for it did not finish.")):
        if any(c.state == state for c in a.capabilities):
            page.para("%s: %s" % (_words(state), text), "- ")
    page.add()
    page.para(STATIC_ONLY, color="muted")
    return page.done()


def access_section(page: Page, a: m.Assessment, short: bool) -> None:
    """In a longer report: only what deserves a look, or everything."""
    caps = concerns(a) if short else a.capabilities
    if caps:
        page.heading("ACCESS TO LOOK AT" if short else "PERMISSION REVIEW")
        access_rows(page, caps, not short)
        page.para(STATIC_ONLY, color="muted")


# -- Ghost Coverage ----------------------------------------------------------------------
def optional_words(c: Coverage) -> str:
    parts = [(len(c.used), "used"), (len([e for e in c.failed if e.external]), "did not finish"),
             (len(c.unavailable), "not available"), (len(c.skipped), "left out"),
             (len(c.irrelevant), "not needed here")]
    return ", ".join("%d %s" % part for part in parts if part[0]) or "none known"


def coverage_line(a: m.Assessment) -> str:
    c = coverage_of(a)
    if c.state == COMPLETE:
        return "COMPLETE for this kind of folder"
    return "%s. %s" % (c.state, " ".join(c.gaps)) if c.gaps else c.state


def coverage_section(page: Page, a: m.Assessment, rows) -> None:
    """`rows` prints the engines that ran, with their results."""
    c = coverage_of(a)
    page.field("Built-in", "%d of %d completed%s" % (
        len(c.done), len(c.wanted), ", %d not needed here" % len(c.not_applicable) if c.not_applicable else ""))
    page.field("Optional", optional_words(c))
    page.add()
    rows(page, a, False)
    for title, engines in (("Did not finish", c.failed), ("Not available", c.unavailable), ("Left out", c.skipped)):
        for e in engines:
            why = "; ".join([e.note] * bool(e.note) + e.errors) or e.status.lower().replace("_", " ")
            page.para("%s: %s, %s" % (title, e.name, why), "- ")
    if c.irrelevant:
        page.para("Not needed here: %s" % ", ".join(e.name for e in c.irrelevant), "- ")
    if a.unsupported:
        page.para("Not opened: %s" % ", ".join(plural(n, kind) for kind, n in sorted(a.unsupported.items())), "- ")
    page.add()
    page.para("COVERAGE: %s" % coverage_line(a), color="success" if c.state == COMPLETE else "warning", bold=True)
    page.para("Coverage says how much was looked at, not how safe it is.", color="muted")


def coverage(a: m.Assessment, style: Style) -> str:
    from .render import engine_rows
    page = Page(style, WIDTH)
    page.brand(a.ghostscan_version, "ASSESSMENT COVERAGE")
    page.field("Reviewed", a.artifact.name)
    coverage_section(page, a, engine_rows)
    if a.limitations:
        page.heading("NOT COVERED")
        for text in a.limitations:
            page.para(text, "- ")
    return page.done()


# -- Ghost Diff ----------------------------------------------------------------------------
def _changes(page: Page, mark: str, words: str, found: List[Change], color: str, shown: int = 5) -> None:
    if not found:
        return
    page.para("%s %s" % (plural(len(found), words.split("|")[0]), words.split("|")[1]), mark + " ", color=color, bold=True)
    for c in found[:shown]:
        more = ", and %d more" % (c.places - 1) if c.places > 1 else ""
        page.para("%s: %s%s" % (c.severity.upper(), c.title, " (%s%s)" % (c.where, more) if c.where else ""), "    ", " " * 6)
    if len(found) > shown:
        page.para("and %d more" % (len(found) - shown), "    ", color="muted")


def _names(page: Page, name: str, items: Optional[List[str]], shown: int = 4) -> None:
    if items is None:
        page.field(name, "not known", column=22)
    else:
        extra = " +%d more" % (len(items) - shown) if len(items) > shown else ""
        page.field(name, "%d%s" % (len(items), "  (%s%s)" % (", ".join(items[:shown]), extra) if items else ""), column=22)


def comparison_section(page: Page, d: Diff) -> None:
    page.field("Previous version", "%s, reviewed %s" % (revision(d.old), clean(d.old.started_at, 25)[:16].replace("T", " ") + " UTC"), column=22)
    page.field("Current version", revision(d.new), column=22)
    if d.same_content:
        page.para("The files are exactly the same.")
    else:
        for name, items in (("Files added", d.added), ("Files changed", d.modified), ("Files removed", d.removed),
                            ("Packages added", d.packages_added), ("Packages removed", d.packages_removed)):
            _names(page, name, items)
    page.heading("ASSESSMENT CHANGES")
    start = len(page.lines)
    _changes(page, "+", "new finding|", d.appeared, "warning")
    for name, before, now in d.access:
        page.para("%s: %s, was %s" % (name, _words(now).lower(), _words(before).lower()), "~ ")
    _changes(page, "-", "earlier finding|no longer there", d.resolved, "success")
    _changes(page, "?", "earlier finding|not checked again, so it may still be there", d.not_rechecked, "warning")
    _changes(page, "*", "finding|new because a check or its data changed, not the files", d.by_rules, "info")
    _changes(page, "*", "earlier finding|dropped because a check or its data changed, not the files", d.dropped_by_rules, "info")
    for name, before, now in d.checks:
        page.para("%s: %s, was %s" % (name, now, before), "~ ")
    if len(page.lines) == start:
        page.para("None.")
    if d.unchanged:
        page.para("%s unchanged" % plural(len(d.unchanged), "finding"), "= ", color="muted")
    for text in d.notes:
        page.para("Note: " + text, color="muted")
    page.add()
    page.field("Previous verdict", d.old.verdict, column=22)
    page.field("Current verdict", d.new.verdict, column=22)


def comparison(d: Diff, style: Style) -> str:
    page = Page(style, WIDTH)
    page.brand("", "UPDATE REVIEW")
    page.field("Reviewed", d.new.artifact.name, column=22)
    comparison_section(page, d)
    page.add()
    rank = (m.LOW_RISK, m.INCONCLUSIVE, m.CAUTION, m.HIGH_RISK)
    if d.appeared or rank.index(d.new.verdict) > rank.index(d.old.verdict):
        page.para("Look at the changes before you update.", style.icon("result") + " ")
    elif not d.anything:
        page.para("Nothing changed since the last review.", style.icon("result") + " ")
    else:
        page.para(d.new.action, style.icon("result") + " ")
    return page.done()


def change_line(d: Diff) -> str:
    """One plain line for an automatic review."""
    if d.same_content or not d.anything:
        return ""
    parts = []
    if d.added is not None:
        parts.append(plural(len(d.added) + len(d.modified or ()) + len(d.removed or ()), "file") + " changed")
    if d.appeared:
        parts.append(plural(len(d.appeared), "new finding"))
    if d.resolved:
        parts.append("%d resolved" % len(d.resolved))
    if d.old.verdict != d.new.verdict:
        parts.append("the verdict was %s" % d.old.verdict)
    return "Since your last review: %s. Compare: /ghostscan:diff" % ", ".join(parts) if parts else ""


# -- Ghost Doctor ----------------------------------------------------------------------------
Check = Tuple[str, str, str]              # "ok", "warn", "bad" or "info"; name; detail


def health(checks: Sequence[Check], state: str, advice: Sequence[str], style: Style) -> str:
    page = Page(style, WIDTH)
    page.brand("", "SYSTEM HEALTH")
    look = {"ok": ("done", "success"), "warn": ("unknown", "warning"), "bad": ("high", "critical"), "info": ("na", "muted")}
    for level, name, detail in checks:
        icon, color = look[level]
        page.para("%s%s" % (name, ": " + detail if detail else ""), style.icon(icon).ljust(5), color="" if level != "bad" else color)
    page.add()
    page.para("STATUS: %s" % state, bold=True, color="success" if state == "READY" else "warning")
    for text in advice:
        page.para(text, style.icon("result") + " ")
    return page.done()
