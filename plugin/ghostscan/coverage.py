"""What a review covered, worked out from the engine results. Separate from how bad anything is."""
from __future__ import annotations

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
