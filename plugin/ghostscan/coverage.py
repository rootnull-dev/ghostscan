"""What a review covered, worked out from the engine results. Separate from how bad anything is."""
from __future__ import annotations

import json
import re
from typing import Dict, List, NamedTuple

from . import model as m

_PACKED = re.compile(r"\.(?:zip|tar|tgz|gz|xz|bz2|zst|7z|rar|whl|egg|gem|jar|war|skill|vsix|crx|xpi|asar|dmg|pkg|"
                     r"deb|rpm|msi|apk|ipa)$", re.I)
_OTHER_MANIFEST = re.compile(
    r"^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|uv\.lock|poetry\.lock|pdm\.lock|"
    r"Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.(?:json|lock)|setup\.(?:py|cfg)|environment\.ya?ml|"
    r"pom\.xml|build\.gradle(?:\.kts)?|gradle\.lockfile|Package\.resolved|packages\.lock\.json|mix\.lock|pubspec\.lock)$|"
    r"\.csproj$")

COMPLETE, PARTIAL, NONE = "COMPLETE", "PARTIAL", "NONE"


class Coverage(NamedTuple):
    state: str
    done: List[m.EngineResult]           # built-in checks that finished
    wanted: List[m.EngineResult]         # built-in checks that apply to this folder
    not_applicable: List[m.EngineResult]
    failed: List[m.EngineResult]         # built-in or optional: it started, or should have, and did not finish
    optional: List[m.EngineResult]       # every optional scanner GhostScan knows
    used: List[m.EngineResult]
    unavailable: List[m.EngineResult]    # would apply here, but not installed or it did not start
    skipped: List[m.EngineResult]        # installed, and left out on purpose
    irrelevant: List[m.EngineResult]     # optional, and nothing here for it to check
    gaps: List[str]                      # what that leaves open, in plain words


def engine_status(e: m.EngineResult) -> str:
    """One accurate phrase. Only an engine that finished may be called completed."""
    if e.status == m.COMPLETED:
        return "Findings reported" if e.findings else "Completed"
    cause = e.cause or _guess(e)
    if e.status == m.NOT_APPLICABLE or cause == m.NOTHING_TO_READ:
        return "Not applicable"
    if cause == m.TIMEOUT:
        return "Timed out"
    if cause == m.DISABLED:
        return "Disabled by user"
    if e.status == m.FAILED or cause == m.BROKEN:
        return "Failed"
    if e.status == m.UNAVAILABLE:
        return "Not installed"
    return "Incomplete"


def _guess(e: m.EngineResult) -> str:
    """Reports saved before 0.3.0 hold only a sentence."""
    text = " ".join([e.note] + e.errors)
    for start, cause in (("installed, but", m.BROKEN), ("time budget", m.TIMEOUT), ("did not finish within", m.TIMEOUT),
                         ("engines are turned off", m.DISABLED), ("needs online lookups", m.DISABLED),
                         ("found no ", m.NOTHING_TO_READ)):
        if start in text:
            return cause
    return ""


def tally(tree) -> Dict[str, int]:
    """Every file found is counted in exactly one of: read, partly, unopened, unreadable."""
    lost = set(tree.unreadable)
    out = {"found": 0, "read": 0, "partly": 0, "unopened": 0, "unreadable": 0, "skipped_folders": len(tree.skipped_dirs)}
    for entry in tree.files:
        kind = "unreadable" if entry.rel in lost else "unopened" if entry.binary or _PACKED.search(entry.name) \
            else "partly" if entry.truncated else "read"
        out[kind] += 1
    out["unreadable"] += len(lost - {entry.rel for entry in tree.files})
    out["found"] = out["read"] + out["partly"] + out["unopened"] + out["unreadable"]
    return out


_VERSION = re.compile(r"(?m)^version\s*[:=]\s*[\"']?([\w.+-]{1,40})")


def stated_version(tree) -> str:
    """The version the project gives itself. A claim, shown as such and never used for a verdict."""
    for name in (".claude-plugin/plugin.json", "package.json", "pyproject.toml", "Cargo.toml", "SKILL.md"):
        entry = tree.root_entry(name)
        if entry is None:
            continue
        text = tree.text(entry)[:200_000]
        if name.endswith(".json"):
            try:
                value = json.loads(text)
            except (ValueError, RecursionError):
                continue
            found = value.get("version") if isinstance(value, dict) else None
            if isinstance(found, str) and re.fullmatch(r"[\w.+-]{1,40}", found):
                return found
            continue
        if name == "SKILL.md":
            text = text[:max(0, text.find("\n---", 3))] if text.startswith("---") else ""
        match = _VERSION.search(text)
        if match:
            return match.group(1)
    return ""


def unsupported(tree) -> Dict[str, int]:
    """Files whose inside no check reads."""
    out: Dict[str, int] = {}
    for entry in tree.files:
        kind = "compiled program" if entry.magic else "packed file" if _PACKED.search(entry.name) else ""
        if kind:
            out[kind] = out.get(kind, 0) + 1
    return out


def needs_packages(tree) -> bool:
    """Lock files and manifests that the dependency check does not take apart itself."""
    return any(_OTHER_MANIFEST.search(entry.name) for entry in tree.files if not entry.low_weight)


def of(a: m.Assessment) -> Coverage:
    builtin = [e for e in a.engines if not e.external]
    optional = [e for e in a.engines if e.external]

    def having(engines: List[m.EngineResult], *states: str) -> List[m.EngineResult]:
        return [e for e in engines if e.status in states]

    wanted = [e for e in builtin if e.status != m.NOT_APPLICABLE]
    done = having(builtin, m.COMPLETED)
    used = having(optional, m.COMPLETED)
    broken = [e for e in wanted if e.status != m.COMPLETED] \
        + having(optional, m.FAILED, m.INCONCLUSIVE, m.PENDING, m.RUNNING)
    gaps = ["%s did not finish." % e.name for e in broken]
    # A missing optional scanner matters only when nothing else did its job for this folder.
    if a.dependencies and any("advisor" in e.capability.lower() for e in having(optional, m.UNAVAILABLE, m.SKIPPED)):
        gaps.append("Known vulnerabilities in packages were not looked up.")
    state = NONE if not done and not used or not a.artifact.files else PARTIAL if gaps or a.partial else COMPLETE
    return Coverage(state, done, wanted, having(builtin, m.NOT_APPLICABLE), broken, optional, used,
                    having(optional, m.UNAVAILABLE), having(optional, m.SKIPPED),
                    having(optional, m.NOT_APPLICABLE), gaps)
