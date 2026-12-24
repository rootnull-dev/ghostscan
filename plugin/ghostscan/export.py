"""Reports as files, for sharing: JSON, Markdown and SARIF 2.1.0.

A shared report names files inside the project and nothing else about this computer: no folder paths, no quoted
file content, no messages from tools. The full local report stays in GhostScan's own data folder.
"""
from __future__ import annotations

import copy
import json
import os
import re
from typing import Any, Dict, List, Mapping
from urllib.parse import quote

from . import __version__, model as m
from .coverage import COMPLETE, engine_status, of as coverage_of
from .decisions import Decision
from .sanitize import label

FORMATS = {"json": "json", "markdown": "md", "sarif": "sarif"}
EXPORT_SCHEMA = "1.0"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_PUBLIC = re.compile(r"^(?:https?|ssh|git)://|^[\w.-]+@[\w.-]+:", re.I)
_SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def shareable(a: m.Assessment) -> m.Assessment:
    a = copy.deepcopy(a)
    a.artifact.path = a.artifact.name
    a.artifact.place = ""
    if not _PUBLIC.search(a.artifact.source):       # a folder on this computer
        a.artifact.source = ""
    for e in a.engines:
        if e.errors:
            e.errors = ["details are in the local report"]
    for f in a.findings + [f for e in a.engines for f in e.findings]:
        f.snippet = ""
    return a


def render(a: m.Assessment, kind: str, accepted: Mapping[int, Decision]) -> str:
    a = shareable(a)
    if kind == "sarif":
        return json.dumps(sarif(a, accepted), indent=2) + "\n"
    if kind == "json":
        return json.dumps(as_json(a, accepted), indent=2) + "\n"
    return markdown(a, accepted)


def as_json(a: m.Assessment, accepted: Mapping[int, Decision]) -> Dict[str, Any]:
    return {"export_schema_version": EXPORT_SCHEMA, "report": a.to_dict(),
            "engine_status": {e.id: engine_status(e) for e in a.engines},
            "accepted": [{"finding": n, "rule": a.findings[n - 1].rule, "reason": d.reason, "at": d.at, "until": d.until}
                         for n, d in sorted(accepted.items())]}


# -- Markdown -------------------------------------------------------------------------------------
def _md(text: Any) -> str:
    """Text from a reviewed project must not turn into links, images, HTML or table cells."""
    return re.sub(r"([\\`*_{}\[\]<>()#!|~&@]|:(?=//)|(?<=www)\.)", r"\\\1", " ".join(str(text).split()))


def markdown(a: m.Assessment, accepted: Mapping[int, Decision]) -> str:
    c, names = coverage_of(a), {e.id: e.name for e in a.engines}
    art, n = a.artifact, a.inventory
    out = ["# GhostScan report: %s" % a.verdict, "", _md(a.action), "", "| | |", "| --- | --- |"]
    for name, value in (("Project", art.name), ("Version", art.version), ("Source", art.source), ("Revision", art.commit),
                        ("Content fingerprint", art.fingerprint), ("Reviewed", a.started_at),
                        ("Files", "%d found, %d read in full" % (n.get("found", 0), n.get("read", 0)) if n else art.files),
                        ("Coverage", " ".join([c.state.capitalize() + "."] + c.gaps))):
        if value:
            out.append("| %s | %s |" % (name, _md(value)))
    out += ["", "## What was found", ""]
    if not a.findings:
        out.append("The completed checks reported nothing." if c.done or c.used else "No check completed.")
    for number, f in enumerate(a.findings, 1):
        where = "%s:%d" % (f.path, f.line) if f.path and f.line else f.path
        out += ["%d. **%s: %s**" % (number, f.severity.upper(), _md(f.title)), ""]
        for name, value in (("Where", where), ("What was seen", f.observed), ("Why it matters", f.why), ("What to do", f.action),
                            ("Not known", f.uncertainty), ("How sure", f.confidence),
                            ("Found by", ", ".join(names.get(e, e) for e in [f.engine] + f.also)), ("Rule", f.rule)):
            if value:
                out.append("   - %s: %s" % (name, _md(value)))
        if number in accepted:
            d = accepted[number]
            out.append("   - Accepted by the person who made this report on %s, until %s: %s" % (_md(d.at), _md(d.until), _md(d.reason)))
        out.append("")
    out += ["## What access it might need", ""]
    out += ["- %s: %s. %s" % (_md(x.name), _md(x.state.capitalize()), _md(x.basis)) for x in a.capabilities] or ["Not recorded."]
    out += ["", "## What was checked", "", "| Engine | Version | Status |", "| --- | --- | --- |"]
    out += ["| %s | %s | %s |" % (_md(e.name), _md(e.version), engine_status(e)) for e in a.engines]
    out += ["", "## What could not be checked", ""] + ["- " + _md(text) for text in a.limitations]
    out += ["", "Files were read and never run. This report is not a guarantee of safety. Made by GhostScan %s." %
            _md(a.ghostscan_version or __version__), ""]
    return "\n".join(out)


# -- SARIF 2.1.0 ------------------------------------------------------------------------------------
def _location(path: str, line: int) -> Dict[str, Any]:
    physical: Dict[str, Any] = {"artifactLocation": {"uri": quote(path, safe="/"), "uriBaseId": "PROJECT"}}
    if line > 0:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def _places(f: m.Finding) -> List[Dict[str, Any]]:
    out = [_location(f.path, f.line)] if f.path else []
    for where in f.locations:
        path, _colon, line = where.rpartition(":")
        place = _location(path, int(line)) if path and line.isdigit() else _location(where, 0)
        if place not in out:        # SARIF wants each place once
            out.append(place)
    return out


def sarif(a: m.Assessment, accepted: Mapping[int, Decision]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    names = {e.id: e.name for e in a.engines}
    for number, f in enumerate(a.findings, 1):
        # The first wording of a rule stands for it; each result carries its own.
        rules.setdefault(f.rule, {"id": f.rule, "shortDescription": {"text": f.title}, "fullDescription": {"text": f.why or f.title},
                                  "help": {"text": f.action or f.title}})
        result: Dict[str, Any] = {
            "ruleId": f.rule, "ruleIndex": list(rules).index(f.rule), "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": " ".join(t for t in (f.title + ".", f.observed) if t)},
            "properties": {"severity": f.severity, "confidence": f.confidence,
                           "engines": [names.get(e, e) for e in [f.engine] + f.also]}}
        places = _places(f)
        if places:
            result["locations"] = places[:1]
            if places[1:]:
                result["relatedLocations"] = places[1:]
        if number in accepted:
            d = accepted[number]
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": d.reason}]
        results.append(result)
    notes = [{"level": "warning", "message": {"text": "%s: %s" % (e.name, engine_status(e))}}
             for e in a.engines if engine_status(e) not in ("Completed", "Findings reported", "Not applicable")]
    c = coverage_of(a)
    return {
        "$schema": _SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "GhostScan", "semanticVersion": a.ghostscan_version or __version__,
                                "informationUri": "https://github.com/rootnull-dev/ghostscan", "rules": list(rules.values())},
                     "extensions": [dict({"name": e.name}, **({"version": e.version} if e.version else {}))
                                    for e in a.engines if e.external and e.status == m.COMPLETED]},
            "originalUriBaseIds": {"PROJECT": {"description": {"text": "The top folder of the reviewed project"}}},
            "invocations": [{"executionSuccessful": a.verdict != m.INCONCLUSIVE and not c.failed,
                             "toolExecutionNotifications": notes}],
            "results": results,
            "properties": {"verdict": a.verdict, "coverage": c.state, "complete": c.state == COMPLETE,
                           "project": a.artifact.name, "fingerprint": a.artifact.fingerprint},
        }]}


def write(text: str, a: m.Assessment, kind: str, cwd: str, name: str = "") -> str:
    """Always a new file: nothing is replaced, and a link is not followed."""
    base = name or "ghostscan-%s-%s.%s" % (re.sub(r"[^\w.-]", "_", label(a.artifact.name, 40)).strip("._") or "report",
                                          a.id[:6], FORMATS[kind])
    path = os.path.join(cwd, os.path.expanduser(base))
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as out:
        out.write(text)
    return path
