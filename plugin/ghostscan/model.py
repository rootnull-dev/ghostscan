"""Assessment schema. Every other module speaks in these types."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List

SCHEMA_VERSION = "1.0"
# Bump when a rule, severity or verdict rule changes: it invalidates the cache.
POLICY_VERSION = "2"

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
CATEGORIES = (
    "advisory",       # known security advisory
    "behavior",       # suspicious behaviour indicator
    "integrity",      # integrity concern
    "privacy",        # privacy concern
    "agent",          # instructions or config that steer an AI assistant
    "missing",        # missing information
)

PENDING = "PENDING"
RUNNING = "RUNNING"
COMPLETED = "COMPLETED"
FAILED = "FAILED"
UNAVAILABLE = "UNAVAILABLE"
NOT_APPLICABLE = "NOT_APPLICABLE"
SKIPPED = "SKIPPED"
INCONCLUSIVE = "INCONCLUSIVE"
STATUSES = (PENDING, RUNNING, COMPLETED, FAILED, UNAVAILABLE, NOT_APPLICABLE,
            SKIPPED, INCONCLUSIVE)

LOW_RISK = "LOW OBSERVED RISK"
CAUTION = "CAUTION"
HIGH_RISK = "HIGH RISK"
# INCONCLUSIVE doubles as the fourth verdict.
VERDICTS = (LOW_RISK, CAUTION, HIGH_RISK, INCONCLUSIVE)


@dataclass
class Finding:
    rule: str                 # stable id, e.g. "GS-INSTALL-001" or "osv:GHSA-..."
    title: str                # short, GhostScan's own words, no file content
    severity: str
    confidence: str
    category: str
    observed: str             # what was observed
    why: str                  # why it matters, plain English
    action: str               # recommended defensive action
    uncertainty: str = ""     # what is still unknown
    topic: str = ""           # shared slug used to merge overlapping findings
    path: str = ""            # relative to the artifact root
    line: int = 0
    snippet: str = ""         # evidence; sanitised centrally before storage
    engine: str = ""          # filled in by the runner
    also: List[str] = field(default_factory=list)       # other engines, same concern
    locations: List[str] = field(default_factory=list)  # "path:line" of repeats
    occurrences: int = 1
    refs: List[str] = field(default_factory=list)       # advisory ids or URLs


@dataclass
class EngineResult:
    id: str
    name: str
    version: str = ""
    external: bool = False
    status: str = PENDING
    capability: str = ""
    findings: List[Finding] = field(default_factory=list)
    duration_ms: int = 0
    files_examined: int = 0
    files_applicable: int = 0
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    note: str = ""            # one short line: why skipped, unavailable, ...


@dataclass
class Artifact:
    name: str
    path: str
    types: List[str] = field(default_factory=list)
    source: str = ""          # origin URL read from .git/config, credentials removed
    commit: str = ""
    fingerprint: str = ""     # sha256 over the reviewed content
    files: int = 0
    bytes: int = 0


@dataclass
class Assessment:
    artifact: Artifact
    engines: List[EngineResult] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)   # merged and sorted
    counts: Dict[str, int] = field(default_factory=dict)
    verdict: str = INCONCLUSIVE
    reason: str = ""          # one sentence: why this verdict
    action: str = ""          # one sentence: what to do next
    limitations: List[str] = field(default_factory=list)
    partial: bool = False     # something that matters could not be read or checked
    id: str = ""
    started_at: str = ""      # ISO 8601 UTC
    duration_ms: int = 0
    cached: bool = False
    mode: str = "smart"
    llm_calls: int = 0        # always 0: nothing in this package can call a model
    ghostscan_version: str = ""
    schema_version: str = SCHEMA_VERSION
    policy_version: str = POLICY_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Assessment":
        def build(kind, raw):
            known = {f.name for f in fields(kind)}
            return kind(**{k: v for k, v in raw.items() if k in known})

        data = dict(data)
        data["artifact"] = build(Artifact, data["artifact"])
        data["findings"] = [build(Finding, f) for f in data.get("findings", [])]
        engines = []
        for raw in data.get("engines", []):
            raw = dict(raw)
            raw["findings"] = [build(Finding, f) for f in raw.get("findings", [])]
            engines.append(build(EngineResult, raw))
        data["engines"] = engines
        return build(cls, data)
