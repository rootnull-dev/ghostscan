"""Report sections about trust: possible access, coverage, what changed, and whether GhostScan works."""
from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from .. import model as m
from ..capabilities import MEANS
from ..compare import Change, Diff, revision
from ..coverage import COMPLETE, of as coverage_of
from ..sanitize import clean
from .page import Page, duration, plural
from .style import Style

WIDTH = 72
ACCESS_COLOR = {m.UNEXPECTED: "critical", m.REVIEW_REQUIRED: "warning", m.EXPECTED: "success",
                m.UNKNOWN: "unknown", m.NOT_ASSESSED: "unknown"}
STATIC_ONLY = "Read from the files, not observed: nothing was run."


def _words(state: str) -> str:
    return state.capitalize()


# -- Ghost Permissions ------------------------------------------------------------------
def access_rows(page: Page, caps: Sequence[m.Capability]) -> None:
    quiet = [c for c in caps if c.state in (m.UNKNOWN, m.NOT_ASSESSED)]
    for c in caps:
        if c in quiet:
            continue
        page.row(c.name, _words(c.state), ACCESS_COLOR.get(c.state, "unknown"))
        page.para(MEANS.get(c.id, ""), "  ")
        where = " (%s)" % (c.path + (":%d" % c.line if c.line else "")) if c.path else ""
        page.para("%s%s%s" % (c.kind + ": " if c.kind else "", c.basis, where), "  ", color="muted")
    for state, text in ((m.UNKNOWN, "No sign of it in the files, which does not prove there is none"),
                        (m.NOT_ASSESSED, "Not assessed, because the check for it did not finish")):
        names = [c.name for c in quiet if c.state == state]
        if names:
            page.para("%s: %s." % (text, ", ".join(names)), color="muted")


def permissions(a: m.Assessment, style: Style) -> str:
    page = Page(style, WIDTH)
    page.brand("PERMISSIONS")
    page.field("Project", a.artifact.name)
    page.add()
    if not a.capabilities:
        page.para("This review was saved before GhostScan recorded permissions. Review the folder again to see them.")
        return page.done()
    access_rows(page, a.capabilities)
    page.heading("WHAT THE WORDS MEAN")
    for state, text in ((m.EXPECTED, "the project openly declares it, and nothing found speaks against it."),
                        (m.REVIEW_REQUIRED, "something points to it that the project does not declare. Often harmless."),
                        (m.UNEXPECTED, "serious evidence was found. Look at the finding before going on.")):
        if any(c.state == state for c in a.capabilities):
            page.para("%s: %s" % (_words(state), text), "- ")
    for kind, text in ((m.DECLARED, "the project asks for it in a setting made for that."),
                       (m.REFERENCE, "a line in the files mentions it. It may never be used."),
                       (m.CONFIGURED, "a settings file sets it up.")):
        if any(c.kind == kind for c in a.capabilities):
            page.para("%s: %s" % (kind, text), "- ")
    page.add()
    page.para(STATIC_ONLY, color="muted")
    return page.done()


def access_section(page: Page, a: m.Assessment) -> None:
    if a.capabilities:
        page.heading("WHAT ACCESS IT MIGHT NEED")
        access_rows(page, a.capabilities)
        page.para(STATIC_ONLY, color="muted")


# -- Ghost Coverage ----------------------------------------------------------------------
def coverage_line(a: m.Assessment) -> str:
    c = coverage_of(a)
    if c.state == COMPLETE:
        return "Complete, from reading the files only"
    return " ".join(["%s." % c.state.capitalize()] + c.gaps)


def _files(page: Page, a: m.Assessment) -> None:
    n = a.inventory
    if not n:
        page.field("Files", "%s (this older report has no further count)" % format(a.artifact.files, ","), column=22)
        return
    page.field("Files found", format(n.get("found", 0), ","), column=22)
    page.field("Read in full", format(n.get("read", 0), ","), column=22)
    for name, key in (("Only partly read", "partly"), ("Not opened", "unopened"), ("Could not be read", "unreadable"),
                      ("Folders left out", "skipped_folders")):
        page.field(name, format(n[key], ",") if n.get(key) else "", column=22)
    known = sum(a.unsupported.values())
    parts = [plural(count, kind) for kind, count in sorted(a.unsupported.items())]
    other = n.get("unopened", 0) - known
    if parts:
        parts += ["%d other, such as images" % other] if other > 0 else []
        page.field("Unsupported types", ", ".join(parts), column=22)


def coverage_section(page: Page, a: m.Assessment, rows) -> None:
    """`rows` prints every engine with its status."""
    c = coverage_of(a)
    _files(page, a)
    page.field("Built-in checks", "%d of %d completed%s" % (
        len(c.done), len(c.wanted), ", %d not applicable" % len(c.not_applicable) if c.not_applicable else ""), column=22)
    page.field("Optional engines", "%d of %d used" % (len(c.used), len(c.optional)) if c.optional else "", column=22)
    page.add()
    rows(page, a)
    reasons = [(e, "; ".join([e.note] * bool(e.note) + e.errors)) for e in c.failed + c.unavailable + c.skipped]
    if any(why for _e, why in reasons):
        page.add()
    for e, why in reasons:
        if why:
            page.para("%s: %s" % (e.name, why), "- ")
    page.add()
    page.para("Coverage: %s" % coverage_line(a), color="success" if c.state == COMPLETE else "warning", bold=True)
    page.para("Coverage says how much was looked at, not how safe it is.", color="muted")


def coverage(a: m.Assessment, style: Style) -> str:
    from .render import engine_rows
    page = Page(style, WIDTH)
    page.brand("COVERAGE")
    page.field("Project", a.artifact.name, column=22)
    coverage_section(page, a, engine_rows)
    if a.limitations:
        page.heading("WHAT COULD NOT BE CHECKED")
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
    for name, a in (("Previous", d.old), ("Current", d.new)):
        page.field(name + " version", a.artifact.version or "not stated", column=22)
        page.field(name + " revision", "%s, reviewed %s UTC" % (
            revision(a), clean(a.started_at, 25)[:16].replace("T", " ")), column=22)
    if d.same_content:
        page.para("The files are exactly the same.")
    else:
        for name, items in (("Files added", d.added), ("Files changed", d.modified), ("Files removed", d.removed),
                            ("Packages added", d.packages_added), ("Packages removed", d.packages_removed)):
            _names(page, name, items)
    page.heading("WHAT CHANGED IN THE REVIEW")
    start = len(page.lines)
    _changes(page, "+", "new finding|", d.appeared, "warning")
    for name, before, now in d.access:
        page.para("%s: %s, was %s" % (name, _words(now).lower(), _words(before).lower()), "~ ")
    _changes(page, "-", "earlier finding|no longer there", d.resolved, "success")
    _changes(page, "?", "earlier finding|not checked again, so it may still be there", d.not_rechecked, "warning")
    _changes(page, "*", "finding|new because a check or its data changed, not the files", d.by_rules, "muted")
    _changes(page, "*", "earlier finding|dropped because a check or its data changed, not the files", d.dropped_by_rules, "muted")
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


def _raised(d: Diff) -> List[str]:
    """Access that deserves more attention now than before."""
    rank = {state: n for n, state in enumerate(m.ACCESS_STATES)}
    return [name for name, before, now in d.access
            if now in (m.UNEXPECTED, m.REVIEW_REQUIRED, m.EXPECTED) and rank[now] < rank[before]]


def in_short(d: Diff) -> str:
    """The update in one or two plain sentences."""
    if d.same_content:
        return "The files are exactly the same as last time."
    parts = []
    raised = _raised(d)
    if raised:
        parts.append("This update shows signs of additional access: %s." % ", ".join(raised))
    if d.appeared:
        parts.append("%s appeared." % plural(len(d.appeared), "new finding"))
    if d.resolved:
        parts.append("%s no longer there." % (plural(len(d.resolved), "earlier finding") + (" is" if len(d.resolved) == 1 else " are")))
    if d.not_rechecked:
        parts.append("%s could not be checked again." % plural(len(d.not_rechecked), "earlier finding"))
    return " ".join(parts) or "The files changed, but the findings and the access did not."


def comparison(d: Diff, style: Style) -> str:
    page = Page(style, WIDTH)
    page.brand("UPDATE REVIEW")
    page.field("Project", d.new.artifact.name, column=22)
    page.para(in_short(d), bold=True)
    page.add()
    comparison_section(page, d)
    page.heading("Recommendation")
    rank = (m.LOW_RISK, m.INCONCLUSIVE, m.CAUTION, m.HIGH_RISK)
    if d.new.verdict == m.HIGH_RISK:
        page.para("Do not update until the evidence has been reviewed.")
    elif d.appeared or rank.index(d.new.verdict) > rank.index(d.old.verdict):
        page.para("Look at the changes before you update.")
    elif _raised(d):
        page.para("Review the additional access before you update.")
    elif not d.anything:
        page.para("Nothing changed since the last review.")
    else:
        page.para(d.new.action)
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
    page.brand("SYSTEM HEALTH")
    page.para("Status: %s" % state, bold=True, color="success" if state == "READY" else "warning")
    word = {"ok": "Works", "warn": "Look", "bad": "Problem", "info": "Note"}
    color = {"ok": "success", "warn": "warning", "bad": "critical", "info": "muted"}
    for level in ("bad", "warn", "ok", "info"):
        found = [(name, detail) for one, name, detail in checks if one == level]
        if found:
            page.add()
            page.add(style.paint(word[level], color[level], True))
        for name, detail in found:
            page.para("%s%s" % (name, ": " + detail if detail else ""), "  ", "    ")
    if advice:
        page.heading("Next steps")
        for text in advice:
            page.para(text, "- ")
    return page.done()


# -- Several projects ----------------------------------------------------------------------------
def collection(found, style: Style, shown: int = 40) -> str:
    """One line for each project. There is no verdict for the whole, because one bad project is enough."""
    page = Page(style, 88)
    page.brand("COLLECTION")
    done = found.reviewed
    page.field("Folder", found.name)
    page.field("Projects", "%d found, %d reviewed" % (len(found.items), len(done)))
    counts = [(v, sum(1 for i in done if i.review.verdict == v)) for v in (m.HIGH_RISK, m.CAUTION, m.INCONCLUSIVE, m.LOW_RISK)]
    page.field("Results", ", ".join("%d %s" % (n, v) for v, n in counts if n) or "none")
    page.field("Partial", "%d with checks missing or unfinished" % len(found.incomplete) if found.incomplete else "")
    page.field("Duration", duration(found.duration_ms))
    page.add()
    colors = {m.LOW_RISK: "success", m.CAUTION: "warning", m.HIGH_RISK: "critical"}
    for item in found.items[:shown]:
        if item.review:
            page.row("%s  %s" % (item.review.id[:6], item.name), item.review.verdict, colors.get(item.review.verdict, "unknown"))
        else:
            page.row("%s  %s" % ("-" * 6, item.name), "NOT REVIEWED", "warning")
            page.para(item.problem, " " * 8, color="muted")
    if len(found.items) > shown:
        page.para("and %d more, least serious last" % (len(found.items) - shown), color="muted")
    if found.unsupported or found.loose or found.cut:
        page.heading("Not included")
        for name, why in found.unsupported[:5]:
            page.para("%s: %s" % (name, why), "- ")
        if len(found.unsupported) > 5:
            page.para("%d more unsupported items" % (len(found.unsupported) - 5), "- ")
        if found.loose:
            page.para("%s outside any project" % plural(found.loose, "file"), "- ")
        if found.cut:
            page.para("There was more here than one collection review covers. Review the rest separately.", "- ")
    page.heading("Recommendation")
    bad, unsure = counts[0][1] + counts[1][1], counts[2][1] + len(found.items) - len(done)
    page.para("Open the reports of the projects at the top before you use them." if bad else
              "Treat the projects without a clear result as not reviewed." if unsure else
              "Nothing significant was found in what was checked. This is not a guarantee of safety." if done else
              "There was nothing to review here. For one project, type /ghostscan followed by its folder.")
    if done:
        page.heading("More details")
        page.add(style.paint("/ghostscan:report %s" % done[0].review.id[:6], "scan"))
    return page.done()
