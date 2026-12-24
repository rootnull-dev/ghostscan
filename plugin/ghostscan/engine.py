"""Common scanner interface and the runner that turns engines into an assessment."""
from __future__ import annotations

import datetime
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable, List, Optional, Set, Tuple

from . import __version__, model as m
from .sanitize import clean, redact, visible
from .walk import Tree, classify


class Options:
    def __init__(self, mode: str = "smart", online: bool = False, external: bool = True,
                 budget: float = 120.0):
        self.mode = mode            # local | smart | explain
        self.online = online        # may package names and versions leave the machine?
        self.external = external    # use installed third-party scanners
        self.budget = budget        # seconds for the whole assessment


class Context:
    def __init__(self, tree: Tree, options: Options, deadline: float):
        self.tree = tree
        self.types = classify(tree)
        self.options = options
        self.deadline = deadline
        self.packages: Set[str] = set()     # declared dependencies, filled in by the dependency check

    def expired(self) -> bool:
        return time.monotonic() > self.deadline

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())


class Engine:
    """One assessment engine: a built-in check or an adapter to an installed tool.

    `run` appends to `result.findings` and sets files_examined / files_applicable.
    It must only read. Raise to report FAILED; set result.status = INCONCLUSIVE
    when it finished without covering what it should.
    """
    id = ""
    name = ""
    version = ""
    capability = ""                     # "Install-time commands"
    artifact_types: Tuple[str, ...] = ()  # empty means every artifact
    requires: Tuple[str, ...] = ()      # executables an adapter needs
    external = False
    core = True                         # failure makes the assessment inconclusive
    limitations: Tuple[str, ...] = ()

    def applicable(self, ctx: Context) -> bool:
        return not self.artifact_types or any(t in ctx.types for t in self.artifact_types)

    def probe(self, ctx: Context) -> Tuple[str, str]:
        """(status, note). PENDING means ready; else UNAVAILABLE or SKIPPED plus why."""
        return m.PENDING, ""

    def cache_token(self) -> str:
        """Changes whenever this engine could give a different answer. Must be cheap."""
        return self.version

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        raise NotImplementedError


Progress = Callable[[m.EngineResult, int, int], None]


def _run_one(engine: Engine, ctx: Context, report: Callable[[m.EngineResult], None]) -> m.EngineResult:
    result = m.EngineResult(engine.id, engine.name,
                            engine.version or ("" if engine.external else __version__), engine.external,
                            capability=engine.capability, limitations=list(engine.limitations))
    start = time.monotonic()
    try:
        if not engine.applicable(ctx):
            result.status = m.NOT_APPLICABLE
        elif engine.external and not ctx.options.external:
            result.status, result.note, result.cause = m.SKIPPED, "left out of this review by your choice", m.DISABLED
        else:
            status, note = engine.probe(ctx)
            result.version = engine.version or result.version
            result.note = note
            if status != m.PENDING:
                result.status = status
                result.cause = getattr(engine, "why_not", "")
            elif ctx.expired():
                result.status, result.note, result.cause = m.SKIPPED, "time budget used up", m.TIMEOUT
            else:
                result.status = m.RUNNING
                report(result)
                engine.run(ctx, result)
                if result.status == m.RUNNING:
                    result.status = m.COMPLETED
    except Exception as error:  # one broken engine must not hide the others
        result.status = m.FAILED
        result.cause = m.TIMEOUT if getattr(error, "timeout", False) else m.BROKEN
        result.errors.append(clean("%s: %s" % (type(error).__name__, error)))
    result.duration_ms = int((time.monotonic() - start) * 1000)
    for finding in result.findings:
        _scrub(finding, engine)
    report(result)
    return result


def _scrub(f: m.Finding, engine: Engine) -> None:
    f.engine = engine.id
    f.snippet = clean(f.snippet) if f.snippet else ""
    f.path = visible(redact(f.path))
    f.title = clean(f.title, 110)
    for name in ("observed", "why", "action", "uncertainty"):
        setattr(f, name, clean(getattr(f, name), 400))
    f.refs = [clean(ref, 120) for ref in f.refs[:8]]
    if f.severity not in m.SEVERITIES:
        f.severity = "medium"
    if f.confidence not in m.CONFIDENCES:
        f.confidence = "low"
    if f.category not in m.CATEGORIES:
        f.category = "behavior"


def assess(target: str, engines: Iterable[Engine], options: Optional[Options] = None,
           progress: Optional[Progress] = None, tree: Optional[Tree] = None,
           packages: Optional[Set[str]] = None) -> m.Assessment:
    """`packages`, if given, is filled with the names of the declared dependencies."""
    from .capabilities import summarize
    from .coverage import needs_packages, stated_version, tally, unsupported
    from .policy import conclude

    options = options or Options()
    start = time.monotonic()
    started_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    deadline = start + options.budget
    tree = tree or Tree(target, deadline)
    ctx = Context(tree, options, deadline)
    ctx.packages = packages if packages is not None else set()
    engines = list(engines)
    done = [0]

    def report(result: m.EngineResult) -> None:
        if result.status != m.RUNNING:
            done[0] += 1
        if progress:
            progress(result, done[0], len(engines))

    native = [e for e in engines if not e.external]
    external = [e for e in engines if e.external]
    results: List[m.EngineResult] = []
    # External engines wait on child processes, so threads let them overlap the native ones.
    with ThreadPoolExecutor(max_workers=max(1, min(4, len(external)))) as pool:
        futures = [pool.submit(_run_one, e, ctx, report) for e in external]
        results += [_run_one(e, ctx, report) for e in native]
        results += [f.result() for f in futures]

    shown = tree.shown or tree.root
    name = os.path.basename(shown.rstrip(os.sep)) or shown
    artifact = m.Artifact(
        name=clean(name, 80), path=visible(redact(shown)), types=ctx.types,
        source=clean(tree.git_origin(), 200), commit=tree.git_commit(), version=stated_version(tree),
        fingerprint=tree.fingerprint, files=len(tree.files), bytes=tree.total_bytes,
        place=clean(tree.place, 200))
    assessment = m.Assessment(
        artifact=artifact, engines=results, id=uuid.uuid4().hex[:12], started_at=started_at,
        mode=options.mode, ghostscan_version=__version__)
    assessment.unsupported = unsupported(tree)
    assessment.inventory = tally(tree)
    assessment.dependencies = bool(ctx.packages) or needs_packages(tree)
    # What an engine hit in this artifact, as opposed to the limits it always has.
    always = {e.id: e.limitations for e in engines}
    core = {e.id for e in engines if e.core}
    gaps = [text for r in results if r.id in core
            for text in r.limitations if text not in always.get(r.id, ())]
    conclude(assessment, tree, core, gaps)
    summarize(assessment, ctx)
    assessment.duration_ms = int((time.monotonic() - start) * 1000)
    return assessment
