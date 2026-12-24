"""osv-scanner (google/osv-scanner): dependencies against published advisories.

Verified with 2.8.1. Looking packages up sends their names and versions to osv.dev,
so that happens only when the user turned online lookups on. Otherwise the tool's
offline mode is used, if the user downloaded its advisory data.
"""
from __future__ import annotations

import glob
import os
import re
import sys
import time
from typing import Any, Dict, List, Tuple

from .. import model as m
from ..engine import Context
from ..sanitize import label
from .base import (ExternalEngine, ToolError, items, last_line, load_object, relative, table, text)

STALE_DAYS = 30
# A folder may hold only one of these; the inventory names a type for the manifests, not for them.
_LOCK_FILES = (
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock",
    "Pipfile.lock", "uv.lock", "pdm.lock", "pylock.toml", "Cargo.lock", "Gemfile.lock", "gems.locked",
    "composer.lock", "gradle.lockfile", "buildscript-gradle.lockfile", "packages.lock.json", "mix.lock",
    "pubspec.lock", "conan.lock", "renv.lock", "cabal.project.freeze", "stack.yaml.lock",
)
_NO_DATA = re.compile(r"could not load db for ([\w .:+-]{1,40}?) ecosystem")
_UNREADABLE = re.compile(r"(?m)^Error running \S+ extractor:")
_SCANNED = re.compile(r"(?m)^Scanned .+ file and found \d+ package")


class OsvScanner(ExternalEngine):
    id = "osv-scanner"
    name = "OSV-Scanner"
    executable = "osv-scanner"
    requires = ("osv-scanner",)
    version_pattern = r"osv-scanner version: (\d[\w.+-]*)"
    capability = "Known security advisories for dependencies"
    artifact_types = ("python", "javascript", "rust", "go", "ruby", "php", "java")
    limitations = (
        "OSV-Scanner only knows published problems, so a new malicious package is not recognized.",
        "It needs a lock file or a dependency list with exact versions.",
    )

    def applicable(self, ctx: Context) -> bool:
        return super().applicable(ctx) or not ctx.tree.single_file and bool(ctx.tree.named(*_LOCK_FILES))

    def uses_network(self, ctx: Context) -> bool:
        return ctx.options.online

    def blocked(self, ctx: Context) -> str:
        if ctx.options.online or _databases():
            return ""
        return "needs online lookups, which are off by default, or advisory data you download yourself"

    def cache_token(self) -> str:
        token = super().cache_token()
        stamps = ["%s:%d" % (path, os.stat(path).st_mtime_ns) for path in _databases()]
        return "|".join([token] + stamps) if token else ""

    def prepare(self, folder: str) -> Dict[str, str]:
        custom = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
        return {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": custom} if custom else {}

    def command(self, ctx: Context) -> List[str]:
        return [
            self.locate(), "scan", "source", "--recursive",
            # An empty config of our own: one inside the project could hide findings.
            "--config=" + os.devnull, "--no-ignore",
            # Call analysis can build the project, which would run its code.
            "--no-call-analysis=all", "--no-resolve" if ctx.options.online else "--offline",
            "--allow-no-lockfiles", "--format=json", self.target(ctx)]

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        code, out, err = self.run_tool(self.command(ctx), ctx, self.timeout)
        # Exit 1 means "advisories found" and hides that some data was missing, so
        # the messages decide what was covered, not the exit code.
        missing = sorted(set(_NO_DATA.findall(err)))
        unreadable = len(_UNREADABLE.findall(err))
        if code not in (0, 1) and not missing and not unreadable:
            raise ToolError("exit code %d: %s" % (code, last_line(err)))
        findings = self.parse(out, ctx.tree.base)
        self.keep(findings, ctx, result)
        result.files_examined = len(_SCANNED.findall(err))
        result.files_applicable = result.files_examined + unreadable
        if missing and not findings and not unreadable and code not in (0, 1):
            result.status = m.SKIPPED
            result.note = "no downloaded advisory data for: %s" % ", ".join(label(x, 30) for x in missing)
        elif missing:
            self.incomplete(result, "OSV-Scanner had no advisory data for: %s." % ", ".join(missing))
        elif not result.files_applicable:
            result.status, result.cause, result.note = m.SKIPPED, m.NOTHING_TO_READ, "found no dependency list it can read"
        if unreadable:
            self.incomplete(result, "OSV-Scanner could not read %d dependency file%s." % (
                unreadable, "" if unreadable == 1 else "s"))
        if not ctx.options.online:
            _note_age(result)

    @staticmethod
    def parse(raw: str, root: str) -> List[m.Finding]:
        findings: List[m.Finding] = []
        malware: Dict[str, List[Tuple[str, List[str]]]] = {}
        rules: Dict[str, str] = {}
        for source in items(load_object(raw).get("results")):
            path = relative(text(table(source.get("source")).get("path")), root)
            for entry in items(source.get("packages")):
                package = table(entry.get("package"))
                name = text(package.get("name")) or text(package.get("commit")) or "unknown"
                shown = " ".join(x for x in (name, text(package.get("version")),
                                             "(%s)" % package["ecosystem"] if package.get("ecosystem") else "") if x)
                bad, known = _advisories(entry)
                if bad:
                    malware.setdefault(path, []).append((shown, bad))
                if known:
                    findings.append(_vulnerable(name, shown, path, known, rules))
        return [_malicious(path, packages) for path, packages in malware.items()] + findings


def _advisories(entry: Dict[str, Any]) -> Tuple[List[str], List[Tuple[float, str]]]:
    """(ids of malware records, [(CVSS score, id)] of ordinary advisories, worst first)."""
    records = {text(v.get("id")): v for v in items(entry.get("vulnerabilities"))}
    groups = items(entry.get("groups")) or [{"ids": [i], "aliases": v.get("aliases")} for i, v in records.items()]
    bad: List[str] = []
    known: List[Tuple[float, str]] = []
    for group in groups:
        ids = [i for i in group.get("ids") or [] if isinstance(i, str) and i]
        if not ids:
            continue
        names = ids + [a for a in group.get("aliases") or [] if isinstance(a, str)]
        details = [table(records.get(i, {}).get("database_specific")) for i in ids]
        # MAL- records carry no score. CWE-506 is GitHub's mark for embedded malicious code.
        malicious = [n for n in names if n.startswith("MAL-")]
        if malicious or any("CWE-506" in (d.get("cwe_ids") or []) for d in details):
            bad.append((malicious or ids)[0])
        else:
            known.append((_score(group, details), ids[0]))
    return bad, sorted(known, key=lambda pair: (-pair[0], pair[1]))


def _score(group: Dict[str, Any], details: List[Dict[str, Any]]) -> float:
    try:
        return float(group.get("max_severity") or "")
    except (TypeError, ValueError):
        words = {text(d.get("severity")).upper() for d in details}
        return 7.0 if words & {"HIGH", "CRITICAL"} else 0.0


def _malicious(path: str, packages: List[Tuple[str, List[str]]]) -> m.Finding:
    # One finding per file: they share a topic and a place, so separate ones would be merged away.
    ids = [i for _, bad in packages for i in bad]
    several = len(packages) > 1
    return m.Finding(
        rule="osv:" + label("+".join(ids[:4]), 80), title="Lists a package reported as malicious",
        severity="critical", confidence="high", category="advisory", topic="known-malware",
        observed="%s in this file %s recorded as malicious in a public security database." % (
            "%d packages" % len(packages) if several else "One package", "are" if several else "is"),
        why="Installing this project would also download that package, and it was reported to harm "
            "the people who install it.",
        action="Do not install this project. If you already did, treat the computer and the "
               "passwords on it as exposed.",
        uncertainty="Records are occasionally wrong or cover only some versions. Check the listed id on osv.dev.",
        path=path, snippet=", ".join(shown for shown, _ in packages), refs=ids)


def _vulnerable(name: str, shown: str, path: str, known: List[Tuple[float, str]],
                rules: Dict[str, str]) -> m.Finding:
    worst, first = known[0]
    # Two packages can share an advisory; they must not share a rule, or they would be merged.
    rule, n = "osv:" + label(first), 1
    while rules.setdefault(rule, name) != name:
        n += 1
        rule = "osv:%s#%d" % (label(first), n)
    count = len(known)
    return m.Finding(
        rule=rule, title="Dependency with a known security bug",
        # An old dependency is an accident waiting for an attacker, not evidence that this
        # project means harm. So even a "critical" CVSS score stops at medium (CAUTION).
        severity="medium" if worst >= 7 else "low", confidence="high", category="advisory",
        topic="advisory:%s:%s" % (label(name, 60), label(first, 40)),
        observed="This project uses a version of a component with %d published security advisor%s.%s" % (
            count, "y" if count == 1 else "ies", " The highest severity score is %.1f out of 10." % worst if worst else ""),
        why="A bug that is publicly known can be used by attackers. This is common in older projects "
            "and does not mean the project itself is malicious.",
        action="Ask the author to update the component, especially if the software will be reachable "
               "from the internet.",
        uncertainty="It was not checked whether the project really uses the affected part.",
        path=path, snippet=shown, refs=[i for _, i in known])


def _databases() -> List[str]:
    """Advisory data the user downloaded for offline use."""
    base = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
    if not base:
        if sys.platform == "darwin":
            base = os.path.expanduser("~/Library/Caches")
        elif os.name == "nt":
            base = os.environ.get("LOCALAPPDATA", "")
        else:
            base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    if not os.path.isabs(base):
        return []
    return sorted(glob.glob(os.path.join(glob.escape(base), "osv-scalibr", "*", "all.zip")))


def _note_age(result: m.EngineResult) -> None:
    ages = [time.time() - os.path.getmtime(path) for path in _databases()]
    days = int(max(ages) // 86400) if ages else 0
    if days > STALE_DAYS:
        result.limitations.append("The downloaded advisory data is up to %d days old." % days)
