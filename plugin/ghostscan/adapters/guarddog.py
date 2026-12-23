"""guarddog (DataDog/guarddog): malware heuristics on package source code.

Verified with 3.2.0. It refreshes lists of popular package names from the internet
every time it starts with old ones, even for `--version`. The lists only matter for
rules that a local scan does not use, so it is given fresh placeholder lists and
stays offline. It analyzes inside its own operating-system sandbox, without network.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Set, Tuple

from .. import model as m
from ..engine import Context
from ..sanitize import label
from .base import (ExternalEngine, ToolError, items, last_line, load_object, number, relative,
                   table, text)
from .concerns import finding

# One run covers one ecosystem, chosen from the files that define a package.
_MANIFESTS = (
    ("pypi", ("setup.py", "pyproject.toml", "setup.cfg", "requirements.txt", "Pipfile")),
    ("npm", ("package.json",)), ("go", ("go.mod",)), ("crates", ("Cargo.toml",)), ("rubygems", ("Gemfile",)),
)
_LISTS = ("pypi", "npm", "go", "rubygems")

# Longest prefix of the rule name wins.
_CONCERNS = {
    "threat-filesystem-autostart": "persistence", "threat-filesystem-destruction": "destructive",
    "threat-filesystem-read": "credential-access", "threat-network": "exfiltration",
    "threat-network-outbound-shady-links": "risky-code", "threat-network-reverse-shell": "reverse-shell",
    "threat-npm-dependency-confusion": "dependency-source", "threat-npm-http-dependency": "dependency-source",
    "threat-npm-preinstall-script": "install-script", "threat-process-cryptomining": "miner",
    "threat-process-download-exec": "download-exec", "threat-process-hooks": "install-script",
    "threat-process-powershell-encoded": "obfuscation", "threat-process-spawn-silent": "risky-code",
    "threat-process-sysinfo": "system-info", "threat-runtime-dynamic-loader": "risky-code",
    "threat-runtime-enumeration": "system-info", "threat-runtime-environment-read": "system-info",
    "threat-runtime-keylogging": "spying", "threat-runtime-obfuscation": "obfuscation",
    "threat-runtime-obfuscation-unicode": "hidden-text", "threat-runtime-screencapture": "spying",
    "threat-runtime-system-info": "system-info", "threat-setup": "install-script",
    "threat-setup-import-aliasing": "obfuscation", "capability-process-hooks": "install-script",
}
_UNCERTAIN = ("This is a pattern match. Ordinary packages trigger it too, and the code was not run "
              "to see what it really does.")


class GuardDog(ExternalEngine):
    id = "guarddog"
    name = "GuardDog"
    executable = "guarddog"
    requires = ("guarddog",)
    version_pattern = r"(?m)^(\d+\.\d+[\w.+-]*)\s*$"
    capability = "Malware patterns in package code"
    artifact_types = ("python", "javascript", "go", "rust", "ruby")
    limitations = (
        "GuardDog looks for code patterns. It misses new techniques and also flags some normal code.",
        "Its checks of package names and publishers need the internet and were not used.",
    )

    def prepare(self, folder: str) -> Dict[str, str]:
        # An empty list counts as missing, so each needs one entry.
        fresh = {"downloaded_timestamp": int(time.time()), "packages": ["ghostscan-placeholder"]}
        for ecosystem in _LISTS:
            with open(os.path.join(folder, "top_%s_packages.json" % ecosystem), "w", encoding="utf-8") as out:
                json.dump(fresh, out)
        return {"GUARDDOG_TOP_PACKAGES_CACHE_LOCATION": folder}

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        # An absolute path that exists: guarddog downloads anything else as a package name.
        target = self.target(ctx)
        seen: Set[Tuple[str, str, int]] = set()
        failed: Set[str] = set()
        for ecosystem in ecosystems(ctx):
            code, out, err = self.run_tool(
                [self.locate(), ecosystem, "scan", target, "--output-format=json"], ctx, self.timeout)
            if code != 0:
                raise ToolError("exit code %d: %s" % (code, last_line(err)))
            report = load_object(out)
            failed.update(table(report.get("errors")))
            fresh = [f for f in self.parse(out, ctx.tree.base) if (f.rule, f.path, f.line) not in seen]
            seen.update((f.rule, f.path, f.line) for f in fresh)
            self.keep(fresh, ctx, result)
        if failed:
            self.incomplete(result, "%d GuardDog rule%s could not run." % (
                len(failed), "" if len(failed) == 1 else "s"))

    @staticmethod
    def parse(raw: str, root: str) -> List[m.Finding]:
        report = load_object(raw)
        if not isinstance(report.get("risk_score"), dict) or not isinstance(report.get("risks"), list):
            raise ValueError("GuardDog's report has no risk assessment")
        # `issues` also counts harmless abilities such as reading files, so only `risks` is used.
        risks = items(report["risks"])
        corroborated = _corroborated(text(report["risk_score"].get("label")), risks)
        findings = []
        for risk in risks:
            rule = label(text(risk.get("threat_rule")) or text(risk.get("name")) or "unknown", 60)
            line = text(risk.get("threat_location")).rpartition(":")[2]
            path = text(risk.get("file_path"))
            findings.append(finding(
                _concern(rule), "guarddog:" + rule, _level(risk, corroborated), _UNCERTAIN,
                path=relative(path, root) if path else "", line=number(int(line)) if line.isdigit() else 0,
                snippet=_evidence(risk)))
        return findings


def ecosystems(ctx: Context) -> List[str]:
    found = [name for name, manifests in _MANIFESTS if ctx.tree.named(*manifests)]
    if not found:       # loose scripts, for example inside a skill
        found = [name for name, kind in (("pypi", "python"), ("npm", "javascript")) if kind in ctx.types]
    return found


def _corroborated(rating: str, risks: List[Dict[str, Any]]) -> Set[str]:
    """Files where GuardDog's top rating is backed by two different serious rules.

    The rating alone is not enough: PyYAML gets 8.8 out of 10 from one rule, and large
    packages such as huggingface_hub collect single hits in unrelated files.
    """
    if rating != "high_risk":
        return set()
    rules: Dict[str, Set[str]] = {}
    for risk in risks:
        if text(risk.get("severity")).lower() == "high":
            rules.setdefault(text(risk.get("file_path")), set()).add(text(risk.get("threat_rule")))
    return {path for path, names in rules.items() if len(names) >= 2}


def _level(risk: Dict[str, Any], corroborated: Set[str]) -> Tuple[str, str]:
    if text(risk.get("severity")).lower() != "high":
        return "low", "low"
    return ("high", "medium") if text(risk.get("file_path")) in corroborated else ("medium", "low")


def _concern(rule: str) -> str:
    known = [prefix for prefix in _CONCERNS if rule.startswith(prefix)]
    return _CONCERNS[max(known, key=len)] if known else "risky-code"


def _evidence(risk: Dict[str, Any]) -> str:
    """The matched line; the code excerpt also holds the lines around it."""
    match, code = text(risk.get("threat_match")).strip(), text(risk.get("threat_code"))
    first = match.splitlines()[0] if match else ""
    return next((line.strip() for line in code.splitlines() if first and first in line), first or code)
