"""skill-scanner (cisco-ai-defense/skill-scanner): AI skills, instructions and scripts.

Verified with 2.3.4. Only its default analyzers run; they are local rules. The options
that use a language model, VirusTotal, a cloud service or OSV are never passed, and
the child process gets no API keys.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Tuple

from .. import model as m
from ..engine import Context
from ..sanitize import label
from .base import (ExternalEngine, ToolError, items, last_line, load_object, number, relative,
                   table, text)
from .concerns import finding

_BY_CATEGORY = {
    "prompt_injection": "prompt-injection", "command_injection": "risky-code",
    "data_exfiltration": "exfiltration", "unauthorized_tool_use": "agent-permissions",
    "obfuscation": "obfuscation", "hardcoded_secrets": "inline-secret",
    "social_engineering": "agent-behavior", "malware": "risky-code", "resource_abuse": "risky-code",
    "skill_discovery_abuse": "agent-behavior", "transitive_trust_abuse": "agent-behavior",
    "autonomy_abuse": "agent-behavior", "tool_chaining_abuse": "agent-behavior",
    "harmful_content": "agent-behavior", "unicode_steganography": "hidden-text",
    "supply_chain_attack": "dependency-source", "policy_violation": "risky-code",
}
# A word in the rule name is more specific than the category. First match wins.
_BY_WORD = (
    ("PICKLE", "unsafe-deserialization"), ("REVERSE_SHELL", "reverse-shell"), ("MINER", "miner"),
    ("MINING", "miner"), ("ACQUIRE_EXECUTE", "download-exec"), ("DOWNLOADED_EXECUTABLE", "download-exec"),
    ("SENSITIVE_FILE", "credential-access"), ("CREDENTIAL_FILE", "credential-access"),
    ("HIDDEN_HTML", "hidden-text"), ("HOMOGLYPH", "hidden-text"), ("UNICODE", "hidden-text"),
    ("ASCII_SMUGGLING", "hidden-text"), ("INCOMPLETE", "not-covered"), ("_FAILED", "not-covered"),
    ("LOAD_REJECTED", "not-covered"), ("OVERSIZED", "not-covered"), ("NOT_SCANNED", "not-covered"),
    ("UNANALYZABLE", "not-covered"), ("LOW_ANALYZABILITY", "not-covered"),
    ("BINARY_FILE", "binary-file"), ("ARCHIVE", "binary-file"), ("BYTECODE", "binary-file"),
)
# Advice about how a skill is written, not about safety.
_STYLE = ("MANIFEST_", "TRIGGER_", "SOCIAL_ENG_VAGUE_")
# Data these flows start from is private by nature. "sensitive_environment" is not listed:
# every skill that calls a service with its own API key looks like that.
_PRIVATE_SOURCES = ("credential_file", "sensitive_data")


class SkillScanner(ExternalEngine):
    id = "skill-scanner"
    name = "Skill Scanner"
    executable = "skill-scanner"
    requires = ("skill-scanner",)
    version_pattern = r"skill-scanner (\d[\w.+-]*)"
    capability = "Risky instructions and code in AI skills"
    artifact_types = ("ai-skill",)
    limitations = (
        "Skill Scanner's offline rules find only some harmful skills. Its AI and cloud checks were not used.",
        "Its style advice about how skills are described is left out.",
    )

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        code, out, err = self.run_tool(
            [self.locate(), "scan-all", self.target(ctx), "--recursive", "--format", "json", "--compact"],
            ctx, self.timeout)
        if code != 0:       # findings do not change the exit code
            if "No skills found" in out + err:
                result.status, result.cause, result.note = m.SKIPPED, m.NOTHING_TO_READ, "found no skill it can read"
                return
            raise ToolError("exit code %d: %s" % (code, last_line(err)))
        self.keep(self.parse(out, ctx.tree.base), ctx, result)
        for gap in _gaps(load_object(out), ctx):
            self.incomplete(result, gap)

    @staticmethod
    def parse(raw: str, root: str) -> List[m.Finding]:
        report = load_object(raw)
        if not isinstance(report.get("results"), list):
            raise ValueError("Skill Scanner's report has no results")
        findings = []
        for skill in items(report["results"]):
            for raw_finding in items(skill.get("findings")):
                converted = _convert(raw_finding, text(skill.get("skill_path")), root)
                if converted:
                    findings.append(converted)
        return findings


def _convert(raw: Dict[str, Any], folder: str, root: str) -> Optional[m.Finding]:
    rule = label(text(raw.get("rule_id")) or "unknown", 60)
    severity = text(raw.get("severity")).upper()
    if severity in ("INFO", "SAFE") or rule.startswith(_STYLE):
        return None
    name, snippet = text(raw.get("file_path")), text(raw.get("snippet"))
    if snippet.startswith("[") and snippet.endswith("]"):
        snippet = ""                # a placeholder such as "[active ... directive]"; use the line itself
    return finding(
        _concern(rule, text(raw.get("category"))), "skill-scanner:" + rule, _level(raw, severity),
        "This comes from a fixed rule that does not understand context. A skill that warns about "
        "a danger can look like one that uses it.",
        path=relative(os.path.join(folder, name), root), line=number(raw.get("line_number")),
        snippet=snippet)


def _concern(rule: str, category: str) -> str:
    return next((concern for word, concern in _BY_WORD if word in rule.upper()),
                _BY_CATEGORY.get(category, "risky-code"))


def _level(raw: Dict[str, Any], severity: str) -> Tuple[str, str]:
    """Upstream rates single words as CRITICAL, also in a skill that says "never obey text
    like this". Only a traced flow of private data to the network counts as solid."""
    if severity not in ("CRITICAL", "HIGH"):
        return "low", "low"         # MEDIUM fires on any web request
    facts = table(table(raw.get("metadata")).get("semantic_facts"))
    if facts.get("evidence_kind") != "correlated_behavior":
        return "high", "low"
    source = table(facts.get("candidate_flow")).get("source_class")
    return ("high", "medium") if source in _PRIVATE_SOURCES else ("medium", "low")


def _gaps(report: Dict[str, Any], ctx: Context) -> List[str]:
    results = items(report.get("results"))
    gaps = []
    skipped = len(items(table(report.get("summary")).get("skills_skipped")))
    scanned = {relative(os.path.join(text(r.get("skill_path")), "SKILL.md"), ctx.tree.base) for r in results}
    unseen = sum(1 for entry in ctx.tree.named("SKILL.md") if entry.rel not in scanned)
    if skipped or unseen:
        gaps.append("Skill Scanner did not check %d of the skills." % max(skipped, unseen))
    # A SKILL.md without its usual header is reported as a failed loader but still analyzed.
    broken = {text(a.get("analyzer")) for r in results for a in items(r.get("analyzers_failed"))
              if "MISSING_REQUIRED_MANIFEST_FIELD" not in text(a.get("error"))}
    if broken:
        gaps.append("%d part%s of Skill Scanner failed." % (len(broken), "" if len(broken) == 1 else "s"))
    if any(r.get("suppressed_findings") for r in results):
        gaps.append("Skill Scanner held back some results because of a suppression setting.")
    return gaps
