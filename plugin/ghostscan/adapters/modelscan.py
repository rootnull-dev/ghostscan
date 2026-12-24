"""modelscan (protectai/modelscan): code hidden in AI model files.

Verified with 0.8.8. It lists what a pickle would call without loading it.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Tuple

from .. import model as m
from ..engine import Context
from ..sanitize import label
from ..walk import MODEL_EXTS
from .base import (ExternalEngine, ToolError, items, last_line, load_object, private_folder, relative,
                   table, text)
from .concerns import finding

_LEVELS = {"CRITICAL": ("high", "high"), "HIGH": ("high", "medium"), "MEDIUM": ("medium", "medium")}
# Lookup helpers that harmless pickles contain as well.
_AMBIGUOUS = {"getattr", "attrgetter"}
# It tries every .bin, .dat and .data file as a pickle, so failures there mean nothing.
_PICKLES = (".pkl", ".pickle", ".joblib", ".dill", ".pt", ".pth", ".ckpt")
_ORDER = {level: rank for rank, level in enumerate(
    [("high", "high"), ("high", "medium"), ("high", "low"), ("medium", "medium"), ("low", "low")])}


class ModelScan(ExternalEngine):
    id = "modelscan"
    name = "ModelScan"
    executable = "modelscan"
    requires = ("modelscan",)
    version_pattern = r"version (\d[\w.+-]*)"
    capability = "Code hidden in AI model files"
    artifact_types = ("ai-model",)
    limitations = (
        "ModelScan recognizes calls it knows to be dangerous. It does not read safetensors, GGUF or "
        "ONNX files, or archives inside archives.",
    )

    def applicable(self, ctx: Context) -> bool:
        return "ai-model" in ctx.types      # a single model file is fine too

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        # Its normal output mixes JSON with log lines, so the report goes to a file.
        with private_folder() as folder:
            report = os.path.join(folder, "report.json")
            code, _, err = self.run_tool(
                [self.locate(), "scan", "-p", self.target(ctx), "-r", "json", "-o", report], ctx, self.timeout)
            # 0 clean, 1 findings, 2 some files failed, 3 nothing scanned; 1 to 3 can come together.
            if code not in (0, 1, 2, 3) or not os.path.isfile(report):
                raise ToolError("exit code %d: %s" % (code, last_line(err)))
            with open(report, encoding="utf-8") as handle:
                raw = handle.read()
        self.keep(self.parse(raw, ctx.tree.base), ctx, result)
        scanned = table(table(load_object(raw).get("summary")).get("scanned")).get("scanned_files")
        names = {text(name).split(":", 1)[0] for name in scanned} if isinstance(scanned, list) else set()
        result.files_examined = len(names)
        result.files_applicable = max(len(names), sum(1 for f in ctx.tree.files if f.ext in MODEL_EXTS))
        if any(f.rule == "modelscan:unreadable" for f in result.findings):
            self.incomplete(result, "ModelScan could not read every model file.")
        elif not names and not result.findings:
            result.status, result.cause, result.note = m.SKIPPED, m.NOTHING_TO_READ, "found no model file in a format it reads"

    @staticmethod
    def parse(raw: str, root: str) -> List[m.Finding]:
        report = load_object(raw)
        if not isinstance(report.get("issues"), list):
            raise ValueError("ModelScan's report has no list of issues")
        by_file: Dict[str, List[Tuple[Tuple[str, str], str, str]]] = {}
        for issue in items(report["issues"]):
            source, _, member = text(issue.get("source")).partition(":")
            module, operator = text(issue.get("module")), text(issue.get("operator"))
            call = "%s.%s" % (module or "?", operator or "?") + (" in %s" % member if member else "")
            by_file.setdefault(source, []).append((_level(issue), module, call))
        findings = [_loads_code(relative(source, root), calls) for source, calls in by_file.items()]
        broken = dict.fromkeys(text(e.get("source")).partition(":")[0] for e in items(report.get("errors")))
        findings += [_unreadable(relative(source, root)) for source in broken
                     if source.lower().endswith(_PICKLES)]
        return findings


def _level(issue: Dict[str, Any]) -> Tuple[str, str]:
    if text(issue.get("operator")) in _AMBIGUOUS:
        return "high", "low"
    return _LEVELS.get(text(issue.get("severity")).upper(), ("low", "low"))


def _loads_code(path: str, calls: List[Tuple[Tuple[str, str], str, str]]) -> m.Finding:
    """One finding per file, however many calls it holds."""
    level, module, _ = min(calls, key=lambda call: _ORDER[call[0]])
    return finding(
        "unsafe-deserialization", "modelscan:" + label(module or "unknown", 40), level,
        "The file was not opened, so what the calls would really do was not observed.",
        path=path, snippet=", ".join(dict.fromkeys(call for _, _, call in calls)))


def _unreadable(path: str) -> m.Finding:
    # Python runs a damaged pickle up to the damage, so this cannot be waved through.
    return finding("not-covered", "modelscan:unreadable", ("medium", "low"),
                   "The file may simply be damaged or in another format.", path=path)
