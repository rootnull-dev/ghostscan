"""Pure functions from an Assessment to text: three report levels, explanations, the short
note for the AI assistant, and JSON.

An assessment can come from a cache file, so dynamic text is made inert again here instead
of trusting that the runner already did it.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Sequence, Tuple

from .. import __version__, model as m
from ..capabilities import concerns
from ..compare import Diff
from ..coverage import of as coverage_of
from ..sanitize import clean, label
from .page import Page, duration, plural, size, wrap  # noqa: F401  (wrap is used by the tests)
from .style import Style, cell_width
from .trust import access_section, change_line, comparison_section, coverage_line, coverage_section

SUMMARY_WIDTH = 72
CONTEXT_LIMIT = 900
MAX_EXPLAINED = 5

SEVERITY_LOOK = {"critical": ("high", "critical"), "high": ("high", "critical"),
                 "medium": ("warning", "warning"), "low": ("info", "info"),
                 "info": ("info", "muted")}
VERDICT_LOOK = {m.LOW_RISK: ("done", "success"), m.CAUTION: ("warning", "warning"),
                m.HIGH_RISK: ("high", "critical"), m.INCONCLUSIVE: ("unknown", "warning")}
UNFINISHED = (m.PENDING, m.RUNNING, m.FAILED, m.INCONCLUSIVE, m.SKIPPED, m.UNAVAILABLE)

SEVERITY_MEANS = {
    "critical": "Critical: evidence of harmful intent, or a package already known to be malicious.",
    "high": "High: dangerous behavior that can happen on install, on load, or without you noticing.",
    "medium": "Medium: unusual enough that a person should look before going ahead.",
    "low": "Low: worth knowing, and common in legitimate software.",
    "info": "Info: background, not a problem by itself.",
}
CONFIDENCE_MEANS = {
    "high": "High confidence: this was read directly from a structured setting or field.",
    "medium": "Medium confidence: this matches a specific pattern in code that can run.",
    "low": "Low confidence: this pattern is often harmless, so it needs a closer look.",
}
TOPIC_MEANS = {
    "install-script": "Some packages run commands by themselves while they are being installed. "
                      "Many use this for setup, but it also means code runs before you use anything.",
    "download-exec": "The code fetches something from the internet and runs it straight away. What "
                     "it fetches can change at any time, so reviewing these files is not enough.",
    "obfuscation": "The code is written so that people cannot easily read it. Sometimes that is "
                   "only compression, and sometimes it hides what the code does.",
    "credential-access": "The code touches places where passwords, keys or logins are kept.",
    "exfiltration": "The code can collect information from this computer and send it elsewhere.",
    "persistence": "The code sets itself up to keep running, for example each time you log in.",
    "security-bypass": "The code turns off or works around a protection on this computer.",
    "reverse-shell": "The code can give someone on another computer control of this one.",
    "miner": "The code is linked to cryptocurrency mining, which uses your computer for someone else.",
    "hidden-text": "The files contain characters you cannot see. They can make text look different "
                   "from what a computer or an AI assistant actually reads.",
    "prompt-injection": "The files contain text that tries to instruct an AI assistant rather than "
                        "inform a person.",
    "agent-permissions": "The project asks for broad permissions for your AI assistant, so it could "
                         "act with fewer questions to you.",
    "agent-hook": "The project adds commands that your AI assistant's program runs automatically.",
    "mcp-unpinned": "The project connects your AI assistant to a tool without fixing its version, so "
                    "a different version could arrive later without review.",
    "mcp-insecure-url": "The project connects your AI assistant to a tool over an unprotected or "
                        "unusual address.",
    "inline-secret": "A password or key appears to be written directly in the files.",
    "dependency-source": "Part of the software comes from somewhere other than the usual package "
                         "registry, so the usual checks may not cover it.",
    "unsafe-deserialization": "Opening a data file of this kind can also run code hidden inside it.",
    "checksum-mismatch": "A file does not match the fingerprint recorded for it, so it was changed "
                         "or replaced after that record was made.",
    "symlink-escape": "A shortcut in the project points to a place outside the project folder.",
    "git-config-exec": "The project's Git settings can run commands during ordinary Git use.",
    "binary-file": "The project includes a compiled program, which cannot be reviewed as text.",
    "known-malware": "This matches software that has already been reported as malicious.",
    "advisory": "A public security notice exists for a component this project uses.",
}
CATEGORY_MEANS = {
    "advisory": TOPIC_MEANS["advisory"],
    "behavior": "This is about something the code appears able to do.",
    "integrity": "This is about whether the files are the ones the author intended.",
    "privacy": "This is about information that could leave your computer.",
    "agent": "This is about content that can steer an AI assistant.",
    "missing": "This is about information that should be there but is not.",
}
METHODOLOGY = (
    "Files were read, never run, installed or imported.",
    "Findings come from fixed rules and any installed scanners listed above. No AI model took "
    "part in the verdict.",
    "A critical or high finding with medium or high confidence gives HIGH RISK. Any other "
    "finding of medium severity or above gives CAUTION.",
    "A required check that did not finish gives INCONCLUSIVE, unless a finding already "
    "calls for review.",
    "Findings from several engines are merged. Agreement never raises severity.",
)
_FILLER = set("a about all an and are can do does explain finding for how in is it me mean of on "
              "please rule show tell that the this to was what why".split())


# ---------------------------------------------------------------- facts

def _where(f: m.Finding) -> str:
    return "%s:%d" % (f.path, f.line) if f.path and f.line else f.path


def _tail(text: str, width: int) -> str:
    """Keep the end of a long path, where the file name is."""
    if cell_width(text) <= width:
        return text
    while cell_width(text) > width - 3:
        text = text[1:]
    return "..." + text


def _incomplete(a: m.Assessment) -> List[m.EngineResult]:
    """Checks that should have finished. An optional scanner that is absent is not one."""
    return [e for e in a.engines if e.status in UNFINISHED
            and not (e.external and e.status in (m.UNAVAILABLE, m.SKIPPED))]


def _unused(e: m.EngineResult) -> bool:
    return e.external and e.status in (m.UNAVAILABLE, m.SKIPPED, m.NOT_APPLICABLE)


def _engine_state(a: m.Assessment, e: m.EngineResult) -> Tuple[str, str, str]:
    """(icon, words, color) for one engine."""
    if e.status == m.NOT_APPLICABLE:
        return "na", "N/A", "muted"
    if e.status != m.COMPLETED:
        return "unknown", {m.FAILED: "FAILED", m.PENDING: "NOT RUN", m.RUNNING: "NOT FINISHED"}.get(
            e.status, e.status), "warning"
    # Merged findings match the totals below; the raw list only guards against hiding one.
    found = [f for f in a.findings if f.engine == e.id or e.id in f.also] or e.findings
    if not found:
        return "done", "NO FINDINGS", "success"
    for severity in m.SEVERITIES:
        same = [f for f in found if f.severity == severity]
        if same:
            break
    else:
        return "warning", "REVIEW", "warning"
    icon, color = SEVERITY_LOOK[severity]
    if icon == "high" and all(f.confidence == "low" for f in same):
        icon, color = "warning", "warning"      # matches the policy: this alone is CAUTION
    word = "NOTED" if severity in ("low", "info") else "REVIEW"
    return icon, "%s: %d %s" % (word, len(same), severity.upper()), color


def _names(a: m.Assessment) -> Dict[str, str]:
    return {e.id: e.name for e in a.engines}


# ---------------------------------------------------------------- shared sections

def _artifact(page: Page, a: m.Assessment) -> None:
    art = a.artifact
    room = page.width - 14
    page.field("Repository" if art.commit or art.source else "Folder",
               _tail(page.style.text(art.name), 2 * room))
    page.field("Files", "%s, %s" % (plural(art.files, "file"), size(art.bytes)))
    ran = [e for e in a.engines if not _unused(e) and e.status != m.NOT_APPLICABLE]
    page.field("Checks", "%d of %d completed" % (
        sum(1 for e in ran if e.status == m.COMPLETED), len(ran)))
    page.field("Coverage", coverage_line(a))
    took = duration(a.duration_ms)
    if a.cached:
        when = " from %s" % clean(a.started_at, 25) if a.started_at else ""
        took = "cached result%s (the scan took %s)" % (when, took)
    page.field("Time", took)


def engine_rows(page: Page, a: m.Assessment, name_unused: bool = True) -> None:
    for e in a.engines:
        if not _unused(e):
            icon, state, color = _engine_state(a, e)
            page.row(icon, e.name, state, color)
    unused = [e.name for e in a.engines if _unused(e)]
    if unused and name_unused:
        page.para("Optional scanners not used: %s" % ", ".join(unused),
                  page.style.icon("na").ljust(5), color="muted", mark=True)


def _counts(page: Page, a: m.Assessment) -> None:
    heads, numbers = "", ""
    for severity in m.SEVERITIES:
        count = a.counts.get(severity, 0)
        width = max(len(severity), len(str(count)))
        lead = "   " if heads else ""
        # Padding stays outside the color codes, so plain and colored output strip alike.
        cell = str(count).center(width)
        number = page.style.paint(str(count), SEVERITY_LOOK[severity][1] if count else "muted",
                                  bool(count))
        heads += lead + severity.upper().ljust(width)
        numbers += lead + cell.replace(str(count), number, 1)
    page.add(page.style.paint(heads.rstrip(), "muted"))
    page.add(numbers)


def _verdict(page: Page, a: m.Assessment) -> None:
    icon, color = VERDICT_LOOK.get(a.verdict, ("unknown", "warning"))
    page.para("VERDICT: %s" % a.verdict, page.style.icon(icon) + " ", color=color, bold=True,
              mark=True)
    page.para(a.reason)
    if a.taken:
        page.para("ACTION TAKEN: %s. %s" % (a.taken, m.TAKEN.get(a.taken, "")), style_mark(page), mark=True)


def style_mark(page: Page) -> str:
    return page.style.icon("result") + " "


def _title(page: Page, number: int, f: m.Finding) -> int:
    """Numbered heading of a finding; returns the indent for what follows."""
    icon, color = SEVERITY_LOOK.get(f.severity, ("warning", "warning"))
    first = "%d. " % number
    page.para("%s %s: %s" % (page.style.icon(icon), f.severity.upper(), f.title), first,
              color=color, bold=True)
    return len(first)


def _ask(page: Page, *requests: str) -> None:
    page.add()
    for i, request in enumerate(requests):
        page.para(request, "Ask: " if i == 0 else "     ", color="scan")


# ---------------------------------------------------------------- reports

def summary(a: m.Assessment, style: Style, follow_up: bool = True) -> str:
    """Level 1: what a person needs to decide."""
    page = Page(style, SUMMARY_WIDTH)
    page.brand(a.ghostscan_version)
    _artifact(page, a)
    page.add()
    engine_rows(page, a)
    page.add()
    _counts(page, a)
    page.add()
    _verdict(page, a)
    if a.findings:
        page.heading("TOP FINDINGS")
        for number, f in enumerate(a.findings[:3], 1):
            indent = _title(page, number, f)
            if f.path:
                page.add(" " * indent + style.paint(
                    _tail(style.text(_where(f)), page.width - indent), "muted"))
        if len(a.findings) > 3:
            page.para("%s not shown here." % plural(len(a.findings) - 3, "more finding"),
                      color="muted")
    access_section(page, a, True)
    if a.limitations:
        page.heading("NOT COVERED")
        for text in a.limitations[:4]:
            page.para(text, "- ")
        if len(a.limitations) > 4:
            page.para("%d more in the technical report." % (len(a.limitations) - 4), "- ")
    if a.action:
        page.heading("NEXT STEP")
        page.para(a.action, style.icon("result") + " ")
    if follow_up:
        _ask(page, "show me the detailed report", *(["explain finding 1"] if a.findings else []))
    return page.done()


def _finding(page: Page, a: m.Assessment, number: int, f: m.Finding) -> None:
    indent = _title(page, number, f)
    names = _names(a)

    def field(name, text):
        page.field(name, text, indent)

    field("Severity", f.severity)
    field("Confidence", f.confidence)
    field("Observed", f.observed)
    field("Why", f.why)
    field("Evidence", _where(f) or "no single file")
    if f.snippet:
        pad = " " * (indent if page.width < 56 else indent + 14)
        page.para(clean(f.snippet), pad + "| ", pad + "| ", color="muted")
    field("Action", f.action)
    field("Uncertainty", f.uncertainty)
    field("Found by", names.get(f.engine, f.engine))
    field("Also seen by", ", ".join(names.get(e, e) for e in f.also))
    places = ", ".join(f.locations)
    hidden = f.occurrences - 1 - len(f.locations)
    if hidden > 0:
        places += ("%s%d more" % (" and " if places else "", hidden))
    field("Other places", places)
    field("References", ", ".join(f.refs))
    field("Rule", f.rule)


def detailed(a: m.Assessment, style: Style) -> str:
    """Level 2: every finding with its evidence."""
    page = Page(style, 88)
    page.brand(a.ghostscan_version)
    _artifact(page, a)
    page.add()
    _verdict(page, a)
    page.add()
    _counts(page, a)
    page.heading("FINDINGS")
    if not a.findings:
        page.para("The completed checks reported nothing."
                  if any(e.status == m.COMPLETED for e in a.engines) else "No check completed.")
    for number, f in enumerate(a.findings, 1):
        if number > 1:
            page.add()
        _finding(page, a, number, f)
    access_section(page, a, False)
    page.heading("ASSESSMENT COVERAGE")
    coverage_section(page, a, engine_rows)
    if a.limitations:
        page.heading("NOT COVERED")
        for text in a.limitations:
            page.para(text, "- ")
    if a.action:
        page.heading("NEXT STEP")
        page.para(a.action, style.icon("result") + " ")
    _ask(page, "show me the technical report", *(["explain finding 1"] if a.findings else []))
    return page.done()


def technical(a: m.Assessment, style: Style, diff: Optional[Diff] = None, no_diff: str = "") -> str:
    """Level 3: how the result was produced."""
    page = Page(style, 88)
    page.brand(a.ghostscan_version)
    art = a.artifact
    _verdict(page, a)
    page.heading("ARTIFACT")
    for name, text in (("Name", art.name), ("Path", art.path), ("Types", ", ".join(art.types)),
                       ("Source", art.source or "not recorded"),
                       ("Commit", art.commit or "not recorded"),
                       ("Fingerprint", art.fingerprint and "sha256 " + art.fingerprint),
                       ("Content", "%s, %s" % (plural(art.files, "file"), size(art.bytes)))):
        page.field(name, text)
    page.field("Coverage", coverage_line(a))
    page.heading("ENGINES")
    for e in a.engines:
        _engine_detail(page, a, e)
    page.heading("CONFIDENCE")
    page.para(", ".join("%s %d" % (c, sum(1 for f in a.findings if f.confidence == c))
                        for c in m.CONFIDENCES) + " (merged findings)")
    if a.limitations:
        page.heading("LIMITATIONS")
        for text in a.limitations:
            page.para(text, "- ")
    if diff or no_diff:
        page.heading("COMPARED WITH THE PREVIOUS REVIEW")
        if diff:
            comparison_section(page, diff)
        else:
            page.para(no_diff)
    page.heading("METHOD")
    for text in METHODOLOGY:
        page.para(text, "- ")
    page.heading("RECORD")
    for name, text in (("Assessment", a.id), ("Started", a.started_at),
                       ("Duration", duration(a.duration_ms)), ("Cached", "yes" if a.cached else "no"),
                       ("Mode", a.mode), ("GhostScan", a.ghostscan_version or __version__),
                       ("Schema", a.schema_version), ("Policy", a.policy_version),
                       ("AI calls", str(a.llm_calls))):
        page.field(name, text)
    return page.done()


def _engine_detail(page: Page, a: m.Assessment, e: m.EngineResult) -> None:
    # This level reports whether the engine worked, not what it found.
    icon, color = ("done", "success") if e.status == m.COMPLETED else _engine_state(a, e)[::2]
    page.row(icon, ("%s %s" % (e.name, e.version)).strip(), e.status.replace("_", " "), color)

    def field(name, text):
        page.field(name, text, 5)

    field("Capability", e.capability)
    if e.status not in (m.NOT_APPLICABLE, m.UNAVAILABLE, m.SKIPPED, m.PENDING):
        field("Work", "%d of %d applicable files in %s, %s" % (
            e.files_examined, e.files_applicable, duration(e.duration_ms),
            plural(len(e.findings), "finding")))
    field("Note", e.note)
    field("Errors", "; ".join(e.errors))
    field("Limits", " ".join(e.limitations))


# ---------------------------------------------------------------- explanations

def _match(a: m.Assessment, query: str) -> List[Tuple[int, m.Finding]]:
    numbered = list(enumerate(a.findings, 1))
    query = query.strip().lower()
    number = re.fullmatch(r"(?:[a-z ]*\s)?#?(\d{1,6})", query)
    if number:
        return [pair for pair in numbered if pair[0] == int(number.group(1))]
    exact = [pair for pair in numbered if pair[1].rule.lower() in query.split()]
    if exact:
        return exact
    words = [w.rstrip("s") for w in re.findall(r"\w+", query) if len(w) > 2 and w not in _FILLER]
    scored = []
    for n, f in numbered:
        text = " ".join((f.rule, f.title, f.topic, f.category, f.severity, f.path)).lower()
        scored.append((sum(1 for w in words if w in text), n, f))
    best = max([score for score, _n, _f in scored], default=0)
    return [(n, f) for score, n, f in scored if score == best] if best else []


def _meaning(f: m.Finding) -> str:
    return (TOPIC_MEANS.get(f.topic.split(":", 1)[0]) or CATEGORY_MEANS.get(f.category, ""))


def explain(a: m.Assessment, query: str, style: Style) -> str:
    """Plain-English explanation from the templates above; no model is involved."""
    page = Page(style, SUMMARY_WIDTH)
    matches = _match(a, query)
    if not matches:
        _no_match(page, a, query)
        return page.done()
    for number, f in matches[:MAX_EXPLAINED]:
        if page.lines:
            page.add()
        indent = " " * _title(page, number, f)
        for name, text in (("What this is", _meaning(f)), ("What was seen", f.observed),
                           ("Where", _where(f)), ("Why it matters", f.why),
                           ("How serious", SEVERITY_MEANS.get(f.severity, "")),
                           ("How sure", CONFIDENCE_MEANS.get(f.confidence, "")),
                           ("Still unknown", f.uncertainty), ("What to do", f.action)):
            page.field(name, text, len(indent), 16)
    if len(matches) > MAX_EXPLAINED:
        page.add()
        page.para("%s also matched. Ask about one by its number." % plural(
            len(matches) - MAX_EXPLAINED, "more finding"))
    return page.done()


def _no_match(page: Page, a: m.Assessment, query: str) -> None:
    page.para('No finding matches "%s".' % clean(query, 80) if query.strip()
              else "Say which finding to explain.")
    _verdict(page, a)
    if a.findings:
        page.heading("FINDINGS YOU CAN ASK ABOUT")
        for number, f in enumerate(a.findings[:MAX_EXPLAINED], 1):
            _title(page, number, f)
        if len(a.findings) > MAX_EXPLAINED:
            page.para("%s in the detailed report." % plural(
                len(a.findings) - MAX_EXPLAINED, "more finding"))
        _ask(page, "explain finding 1")


# ---------------------------------------------------------------- machine output

def _inert(text: str, limit: int) -> str:
    """Titles are GhostScan's own words, but markup in one could still imitate a system tag."""
    return re.sub(r"[^A-Za-z0-9 .,:;()'/@+_-]", "_",
                  clean(text, limit).replace("\u2026", "..."))


def notice(a: m.Assessment, diff: Optional[Diff] = None, follow_up: bool = True) -> str:
    """Short form for automatic reviews. Claude Code prefixes every line of a hook
    message with the hook's name, so this stays at a few plain lines."""
    mark = {m.LOW_RISK: "\u2713", m.CAUTION: "!", m.HIGH_RISK: "\u00d7"}.get(a.verdict, "?")
    ran = [e for e in a.engines if e.status == m.COMPLETED]
    wanted = [e for e in a.engines if e.status == m.COMPLETED or e in _incomplete(a)]
    lines = ["GhostScan [%s] %s: %s" % (mark, a.verdict, clean(a.artifact.name, 60)),
             "%s, %d of %d checks completed" % (
                 plural(a.artifact.files, "file"), len(ran), len(wanted))]
    serious = [f for f in a.findings if f.severity in ("critical", "high", "medium")]
    for f in serious[:3]:
        where = " (%s)" % clean(_where(f), 80) if f.path else ""
        lines.append("- %s: %s%s" % (f.severity.upper(), clean(f.title, 110), where))
    if len(serious) > 3:
        lines.append("- and %d more" % (len(serious) - 3))
    unexpected = [c.name.lower() for c in concerns(a) if c.state == m.UNEXPECTED]
    if unexpected:
        lines.append("Unexpected access: %s" % ", ".join(unexpected))
    if a.verdict == m.INCONCLUSIVE:
        lines.append(clean(a.reason, 160))
    else:
        lines += [clean(text, 160) for text in coverage_of(a).gaps[:2]]
    if diff:
        lines += [clean(text, 200) for text in [change_line(diff)] if text]
    lines.append(clean(a.action, 160))
    lines.append("Not run, so runtime behavior is unknown.%s" % (" Full report: /ghostscan:report" if follow_up else ""))
    return "\n".join(lines)


def model_context(a: m.Assessment) -> str:
    """Facts for the AI assistant: no snippets, and artifact names reduced by `label`."""
    verdict = a.verdict if a.verdict in m.VERDICTS else m.INCONCLUSIVE
    head = ["Verdict: %s. GhostScan %s assessed %s (%s%s)." % (
        verdict, label(a.ghostscan_version or __version__, 20), label(a.artifact.name, 50),
        plural(a.artifact.files, "file"), ", cached result" if a.cached else "")]
    if verdict == m.INCONCLUSIVE and a.reason:
        head.append("Reason: %s" % _inert(a.reason, 140))
    counts = ["%d %s" % (a.counts.get(s, 0), s) for s in m.SEVERITIES if a.counts.get(s)]
    head.append("Findings: %s." % (", ".join(counts) or "none"))
    foot = []
    gaps = len(_incomplete(a))
    if gaps:
        foot.append("Incomplete checks: %d." % gaps)
    if any("vulnerabilities" in text for text in coverage_of(a).gaps):
        foot.append("Known package vulnerabilities were not looked up.")
    foot.append("Runtime behavior was not evaluated.")
    if verdict == m.LOW_RISK:
        foot.append("This is not a guarantee of safety.")
    return _fit(head, _context_findings(a.findings[:3]), foot, len(a.findings))


def _context_findings(findings: Sequence[m.Finding]) -> List[str]:
    out = []
    for number, f in enumerate(findings, 1):
        place = " in %s%s" % (label(f.path, 60), ":%d" % f.line if f.line else "") if f.path else ""
        out.append("%d. %s, %s confidence: %s%s" % (
            number, _inert(f.severity, 10), _inert(f.confidence, 10), _inert(f.title, 90), place))
    return out


def _fit(head: List[str], items: List[str], foot: List[str], total: int) -> str:
    """Drop findings from the end until the note fits, and always say how many are missing."""
    while True:
        hidden = total - len(items)
        more = ["%s not listed here." % plural(hidden, "more finding")] if hidden else []
        text = "\n".join(head + items + more + foot)
        if len(text) <= CONTEXT_LIMIT or not items:
            return text
        items = items[:-1]


def to_json(a: m.Assessment) -> str:
    return json.dumps(a.to_dict(), indent=2, ensure_ascii=True)
