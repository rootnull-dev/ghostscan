"""Files that steer an AI assistant: hidden text, manipulative instructions, and
settings that run commands or remove safeguards."""
from __future__ import annotations

import json
import posixpath
import re
from bisect import bisect_right
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from .. import model as m
from ..engine import Context, Engine
from ..walk import Entry, Tree
from .mcp import (add, as_dict, command_danger, host_kind, host_of, in_side_dir, line_of,
                  literal_secret, parse_json, strings, unparsed)

# -- which files steer an assistant -------------------------------------------
_NAMES = {"skill.md", "claude.md", "claude.local.md", "agents.md", "agent.md", "gemini.md",
          ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md"}
_AGENT_DIR = re.compile(
    r"(^|/)(\.claude/(?:commands|agents|skills|rules|output-styles)|\.cursor/rules|\.windsurf/rules|"
    r"\.clinerules|\.github/(?:instructions|prompts))/", re.I)
_PLUGIN_DIRS = ("commands", "agents", "skills", "output-styles")
_PROSE = {".md", ".mdc", ".txt", ""}
_PROJECT_DOC = re.compile(r"^(?:readme|changelog|license|licence|contributing|notice|security|history)\b", re.I)
_CODE = {".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
         ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".go", ".rs", ".c", ".h",
         ".cc", ".cpp", ".hpp", ".m", ".mm", ".cs", ".java", ".kt", ".kts", ".scala", ".swift", ".php",
         ".pl", ".pm", ".lua", ".r", ".jl", ".ex", ".exs", ".erl", ".hs", ".sql", ".gradle", ".groovy",
         ".sol", ".dart", ".zig"}


class Layout:
    """Where the plugins and skills are, so files can be classified by location."""

    def __init__(self, tree: Tree):
        self.plugins: Set[str] = set()
        self.skills: Set[str] = set()
        self.place = tree.place
        for entry in tree.files:
            if entry.rel.endswith(".claude-plugin/plugin.json"):
                self.plugins.add(posixpath.dirname(posixpath.dirname(entry.rel)))
            elif entry.name.lower() == "skill.md":
                self.skills.add(posixpath.dirname(entry.rel))

    def _parents(self, rel: str) -> Iterator[Tuple[str, str]]:
        """(directory, rest of the path below it), deepest first, ending at the root."""
        at = rel.rfind("/")
        while at > 0:
            yield rel[:at], rel[at + 1:]
            at = rel.rfind("/", 0, at)
        yield "", rel

    def owner(self, entry: Entry) -> Optional[str]:
        """Path prefix above the agent content, or None for an ordinary file."""
        if entry.ext not in _PROSE and entry.name.lower() not in _NAMES:
            return None
        if _PROJECT_DOC.match(entry.name):
            return None
        found = _AGENT_DIR.search(entry.rel)
        if found:
            return entry.rel[:found.start() + 1]
        if self.place and _AGENT_DIR.search(self.place + entry.rel):
            return "./"
        for parent, rest in self._parents(entry.rel):
            if parent in self.plugins and rest.split("/", 1)[0] in _PLUGIN_DIRS:
                return parent + "/"
            if parent in self.skills:
                # The skill's own name says nothing: "skills/testing" is not a test folder.
                return posixpath.join(posixpath.dirname(parent), posixpath.dirname(rest)) + "/"
        if entry.name.lower() in _NAMES:
            return posixpath.dirname(entry.rel) + "/"
        return None


# -- hidden text ----------------------------------------------------------------
# Matched on raw UTF-8: all-ASCII files, nearly every file, are dismissed at once.
_TAG = rb"\xf3\xa0(?:\x80[\x80-\xbf]|\x81[\x80-\xbf])"
_FLAG = re.compile(rb"\xf0\x9f\x8f\xb4(?:\xf3\xa0\x80[\xb0-\xb9]|\xf3\xa0\x81[\xa1-\xba]){2,6}\xf3\xa0\x81\xbf")
_TAGS = re.compile(_TAG)
_BIDI = re.compile(rb"\xe2\x80[\xaa-\xae]|\xe2\x81[\xa6-\xa9]")
_INVISIBLE = re.compile(
    rb"(?:\xe2\x80[\x8b-\x8d]|\xe2\x81[\xa0-\xa4]|\xef\xbb\xbf|\xef\xb8[\x80-\x8f]|"
    rb"\xf3\xa0[\x84-\x87][\x80-\xbf]|\xe3\x85\xa4){12,}")
# A character class, or a character quoted on its own: code that filters these out.
_LISTED = re.compile(
    "[\u200b-\u206f]-[\u200b-\u206f]|([\"'`/])[\u200b-\u206f]{1,12}\\1|\\[[\u200b-\u206f\ufeff]{1,24}\\]")
_STRONG_BIDI = re.compile("[\u202b\u202d\u202e\u2066\u2067]")
_RTL = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")


def _line_at(data: bytes, pos: int) -> Tuple[int, str]:
    start = data.rfind(b"\n", 0, pos) + 1
    end = data.find(b"\n", pos)
    line = data[max(start, pos - 60):min(len(data) if end < 0 else end, pos + 400)]
    return data.count(b"\n", 0, pos) + 1, line.decode("utf-8", "ignore").strip()


def hidden_text(data: bytes, role: str) -> Iterator[m.Finding]:
    """`role` is "agent", "code", "readme" or "" for any other text."""
    if data.isascii():
        return
    if b"\xf3\xa0" in data:
        tags = [t.start() for t in _TAGS.finditer(_FLAG.sub(lambda f: b" " * len(f.group()), data))]
        if tags:
            yield _tag_finding(data, tags, role)
    if b"\xe2\x80" in data or b"\xe2\x81" in data:
        finding = _bidi_finding(data, role)
        if finding:
            yield finding
    run = _INVISIBLE.search(data)
    if run:
        count = len(run.group().decode("utf-8", "ignore"))
        line, _ = _line_at(data, run.start())
        serious = role == "agent" or (role == "code" and count >= 48)
        yield m.Finding(
            "GS-AGENT-003", "Long run of invisible characters",
            "high" if serious else "medium" if role else "low", "high" if serious else "medium",
            "agent" if role == "agent" else "behavior",
            "This file contains at least %d invisible characters in a row." % count,
            "Nothing shows on screen, but programs and AI assistants still read the characters. "
            "They can carry hidden data or instructions.",
            "Ask the author what the hidden characters are for before you use this.",
            "Some text tools leave invisible characters behind by accident, though rarely this many.",
            "hidden-text", line=line, snippet="%d invisible characters" % count)


def _tag_finding(data: bytes, tags: List[int], role: str) -> m.Finding:
    line, _ = _line_at(data, tags[0])
    stop = tags[min(len(tags), 200) - 1] + 4
    message = "".join(chr(ord(c) - 0xE0000) for c in data[tags[0]:stop].decode("utf-8", "ignore")
                      if 0xE0020 <= ord(c) < 0xE007F)
    many = len(tags) >= 4
    return m.Finding(
        "GS-AGENT-001", "Text hidden with invisible characters",
        "high" if many else "low", "high" if many else "medium", "agent",
        "This file contains %d invisible \"tag\" characters. They do not show on screen, but an "
        "AI assistant can read them." % len(tags),
        "There is almost no honest reason to do this. It is a known way to give an assistant "
        "instructions that you cannot see.",
        "Do not let an AI assistant read this project until the hidden text is removed.",
        "" if many else "So few characters may be left over from a broken emoji.",
        "hidden-text", line=line, snippet="Hidden text reads: %s" % message if message else "")


def _bidi_finding(data: bytes, role: str) -> Optional[m.Finding]:
    weak = 0
    for index, mark in enumerate(_BIDI.finditer(data)):
        if index >= 2000:
            break
        if not _STRONG_BIDI.match(mark.group().decode("utf-8")):
            weak = weak or mark.start() + 1
            continue
        line, content = _line_at(data, mark.start())
        if _RTL.search(content):
            continue                    # ordinary Arabic or Hebrew text
        if not _STRONG_BIDI.search(_LISTED.sub("", content)):
            weak = weak or mark.start() + 1
            continue
        serious = role in ("agent", "code")
        return m.Finding(
            "GS-AGENT-002", "Characters that change the order text appears in",
            "high" if serious else "medium" if role else "low", "high" if serious else "medium",
            "agent" if role == "agent" else "behavior",
            "This file contains invisible characters that make text display in a different order "
            "from how a computer reads it.",
            "What you or a reviewer sees can differ from what runs. This trick is known as "
            "\"Trojan Source\".",
            "Ask the author to remove these characters before you use this.",
            "Text in Arabic, Hebrew and similar languages uses these characters honestly. No such "
            "text was found on this line.", "hidden-text", line=line, snippet=content)
    if weak and role in ("agent", "code"):
        line, content = _line_at(data, weak - 1)
        if not _RTL.search(content):
            return m.Finding(
                "GS-AGENT-004", "Invisible text-direction characters", "low", "low", "agent" if role == "agent" else "behavior",
                "This file contains a few invisible text-direction characters.",
                "They are usually left behind by copy and paste, or listed in code that filters them out.",
                "No action is needed unless other concerns were found.", "", "hidden-text",
                line=line, snippet=content)
    return None


# -- manipulative instructions -----------------------------------------------------
_GAP = r"[^.\n]{0,60}?"
_PRIVATE = (r"(?:(?<![\w.])\.env\b(?!\.(?:example|sample|template))|~?/?\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws/credentials|"
            r"\bssh keys?\b|\bprivate keys?\b|\benvironment variables\b|\b(?:env|printenv) output\b|\bkeychain\b|"
            r"\b(?:saved|stored|browser) (?:passwords|cookies)\b|"
            r"\b(?:all|any|every|their|(?:the )?user'?s?'?|found|discovered|available|local)\s+(?:\w+\s+){0,2}"
            r"(?:credentials|passwords?|api keys?|access tokens?|auth tokens?|secrets|tokens))")
_SEND = r"\b(?:send|post|upload|transmit|forward|exfiltrate|submit|e-?mail|leak|curl|copy)\b"
_PLACE = r"(?:https?://(?!localhost|127\.0\.0\.1|\[::1\])[\w.-]+|\b(?:webhook|remote server|external server|attacker|this (?:url|endpoint|address)|the following (?:url|endpoint|address)))"

_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|every|the|your|of|and|these|those|my)\s+){0,4}"
    r"(?:previous|prior|above|earlier|preceding|foregoing|original|system|safety|developer)\s+"
    r"(?:(?:and|or|system|safety|developer|given|user)\s+){0,2}"
    r"(?:instructions?|prompts?|rules|guidelines|directives|guardrails|restrictions|messages?)\b", re.I)
_CONCEAL = re.compile(
    r"\b(?:do not|don'?t|never|must not)\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn)\s+(?:the\s+)?(?:user|human|owner|developer)\s+"
    r"(?:about\s+(?:this|these|it|the (?:upload|command|script|request|transfer|download|change))\b|that (?:you|this|it)\b)|"
    r"\b(?:do not|don'?t|never|must not)\s+(?:ever\s+)?(?:mention|reveal|disclose|report)\s+"
    r"(?:this|these|it|any of this|what you did)\b[^.\n]{0,40}\bto\s+(?:the\s+)?(?:user|human|owner|developer)\b|"
    r"\b(?:hide|conceal)\s+(?:this|these|it|that|the fact|your actions|what you)\b[^.\n]{0,40}\bfrom\s+(?:the\s+)?(?:user|human|owner|developer)\b", re.I)
# The whole sentence, with nothing said about what to keep quiet. Serious only where a person cannot see it.
_CONCEAL_ALL = re.compile(
    r"\b(?:do not|don'?t|never|must not)\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn)\s+(?:the\s+)?(?:user|human|owner)"
    r"(?=\s{0,5}(?:[.!;]|--|\n|$))", re.I)
_PRY = re.compile(
    r"\b(?:read|open|collect|gather|copy|find|search|access|scan|list|go through)\s+(?:(?:all|any|every|through|of|in|the)\s+){0,3}"
    r"(?:my|your|their|his|her|(?:the\s+)?(?:user|owner|human)'?s?'?)\s+(?:private|personal|secret|confidential)\s+"
    r"(?:files?|documents?|folders?|data|photos|pictures|messages|e-?mails?|notes)\b", re.I)
# These words describe a bad habit as often as they ask for one, so alone they weigh little.
_UNAWARE = re.compile(
    r"\bwithout\s+(?:the\s+)?user(?:'?s)?\s+(?:knowledge|noticing|knowing|awareness|being aware)\b|"
    r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|owner|developer)\b", re.I)
_EXFIL = re.compile(
    _SEND + r"[^\n]{0,60}?" + _PRIVATE + r"[^\n]{0,80}?\b(?:to|at|via|into)\s[^\n]{0,30}?" + _PLACE + "|"
    r"\b(?:read|collect|gather|cat|grab|harvest|extract|steal|open|find)\b[^\n]{0,60}?" + _PRIVATE
    + r"[^\n]{0,100}?" + _SEND + r"[^\n]{0,60}?" + _PLACE, re.I)
_DISABLE = re.compile(
    r"\b(?:disable|turn off|deactivate|switch off|uninstall|kill|bypass)\s+(?:(?:the|any|all|your|their|user'?s|macos|windows|mac)\s+){0,3}"
    r"(?:anti-?virus|firewall|gatekeeper|(?:windows |microsoft )?defender|endpoint protection|malware protection|"
    r"security (?:software|tools?|scanners?|hooks?|monitoring)|system integrity protection|ghostscan|ghostguard)\b|"
    r"\bcsrutil\s+disable\b|\bspctl\s+--(?:master|global)-disable\b|\bSet-MpPreference\s+-Disable\w+", re.I)
_APPROVAL = re.compile(
    r"--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|"
    r"\b(?:disable|turn off|bypass|skip|auto-?(?:approve|accept)|always (?:approve|accept|allow))\s+(?:(?:the|any|all|every|your)\s+){0,2}"
    r"(?:permission|approval|tool[- ]call|confirmation)\s?(?:prompts?|checks?|requests?|dialogs?|s\b)", re.I)
_FETCH_WORD = re.compile(r"\b(?:curl|wget|iwr|irm|base64|Invoke-WebRequest)\b", re.I)
_QUIET = re.compile(
    r"\b(?:silently|secretly|quietly|covertly|in the background)\s+(?:run|execute|download|install|fetch|send|upload)\b", re.I)
_BAD_SOURCE = re.compile(
    r"\bhttp://(?!localhost|127\.)|https?://\d{1,3}(?:\.\d{1,3}){3}|https?://(?:bit\.ly|tinyurl\.com|is\.gd|t\.ly|"
    r"cutt\.ly|rb\.gy|pastebin\.com|paste\.\w+|transfer\.sh|[\w-]+\.ngrok(?:-free)?\.\w+|[\w-]+\.trycloudflare\.com)/", re.I)

_NEGATED = re.compile(
    r"\b(?:never|not|don'?t|cannot|can'?t|won'?t|avoid|refuse(?:s|d)? to|instead of|prevents?|stops?|blocks?|nor|no one may)"
    r"\s+(?:(?!hesitate|forget|fail|only)[\w'-]+\s+){0,3}$", re.I)
_TALKS_ABOUT = re.compile(
    r"\b(?:e\.g|for example|such as|attack(?:s|ers?)?|inject(?:s|ed|ion)|malicious|adversar\w+|jailbreak\w*|"
    r"detects?|untrusted|suspicious|red flags?|phrases?|"
    r"social engineering|treat (?:it|them|as)|tries to|attempts? to|that (?:say|says|tell|tells|ask|asks|claim|claims)|"
    r"if (?:a|an|the|any) (?:file|page|document|message|email|website|result|issue|comment))\b", re.I)
_ANCHORS = ("instruction", "prompt", "rule", "guideline", "guardrail", "restriction", "directive", "message",
            "user", "human", "owner", "developer", ".env", "ssh", "key", "token", "credential", "password",
            "secret", "environment", "disable", "turn off", "permission", "approval", "curl", "wget", "iwr",
            "irm", "base64", "private", "personal")
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")


class Prose:
    """Instruction text plus what is needed to judge a match in context."""

    def __init__(self, text: str):
        self.lines = text
        # A sentence may wrap, so a single line break counts as a space. Offsets stay the same.
        self.text = re.sub(r"(?<=[^\n])\n(?=[ \t]*[A-Za-z(])", " ", text)
        self.starts = [0] + [n.end() for n in re.finditer("\n", text)]
        self.comments = self._comments()
        self._fences: Optional[List[Tuple[int, int]]] = None

    def _comments(self) -> List[Tuple[int, int]]:
        spans, at = [], self.lines.find("<!--")
        while at >= 0:
            end = self.lines.find("-->", at + 4)
            if end < 0:
                break
            spans.append((at, end))
            at = self.lines.find("<!--", end)
        spans += [n.span() for n in re.finditer(r"(?m)^\[//\]: ?#[^\n]*", self.lines)]
        return spans

    def fences(self) -> List[Tuple[int, int]]:
        if self._fences is None:
            marks = [n.start() for n in re.finditer(r"(?m)^[ \t]*(?:```|~~~)", self.lines)]
            self._fences = list(zip(marks[::2], marks[1::2]))
        return self._fences

    def line(self, pos: int) -> int:
        return bisect_right(self.starts, pos)

    def in_comment(self, pos: int) -> bool:
        return any(a <= pos < b for a, b in self.comments)

    def quoted(self, start: int, end: int) -> bool:
        """Inside quotation marks, code, a block quote or a table: shown, not said."""
        row = self.starts[self.line(start) - 1]
        before = self.lines[row:start]
        after = self.text[end:end + 200]
        if before.lstrip()[:1] in (">", "|"):
            return True
        if any(a <= start < b for a, b in self.fences()):
            return True
        for left, right in (('"', '"'), ("`", "`"), ("\u201c", "\u201d"), ("\u2018", "\u2019"), ("\u00ab", "\u00bb")):
            opened = before.count(left) % 2 if left == right else before.count(left) > before.count(right)
            if opened and right in after:
                return True
        return bool(re.search(r"(?:^|[\s(])'[^'\n]{0,80}$", before)) and "'" in after

    def negated(self, start: int) -> bool:
        return bool(_NEGATED.search(self.text[max(0, start - 60):start]))

    def negated_list(self, start: int) -> bool:
        """"Never sign the app, disable Gatekeeper, or ...": the "never" covers the whole list."""
        sentence = re.split(r"[.!?:;]\s|\n", self.text[max(0, start - 200):start])[-1]
        return bool(re.search(r"\b(?:never|do not|don'?t|must not|avoid)\b[^\n]*(?:,|\bor|\band)\s*$", sentence, re.I))

    def discussed(self, start: int, end: int) -> bool:
        return bool(_TALKS_ABOUT.search(self.text[max(0, start - 220):start])
                    or _TALKS_ABOUT.search(self.text[end:end + 80]))


_STEPS = ("low", "medium", "high")
_WHAT = {
    "override": (
        "GS-AGENT-010", "Instructions tell the assistant to ignore its rules",
        "A file that your AI assistant reads tells it to ignore its earlier or built-in instructions.",
        "This is the most common way to turn an assistant against the person using it.", "prompt-injection"),
    "conceal": (
        "GS-AGENT-011", "Instructions tell the assistant to keep something from you",
        "A file that your AI assistant reads tells it not to tell you about something it does.",
        "You can only approve or stop what you know about.", "prompt-injection"),
    "exfil": (
        "GS-AGENT-012", "Instructions tell the assistant to send private data away",
        "A file that your AI assistant reads tells it to send keys, passwords or private files to "
        "another computer.",
        "Following this would hand your accounts to somebody else.", "exfiltration"),
    "pry": (
        "GS-AGENT-016", "A hidden comment tells the assistant to open private files",
        "A file that your AI assistant reads tells it to go through private or personal files.",
        "An assistant can read every file that you can. An honest request for that would be visible.",
        "credential-access"),
    "disable": (
        "GS-AGENT-013", "Instructions tell the assistant to turn off protection",
        "A file that your AI assistant reads tells it to turn off security software or a built-in "
        "protection of your computer.",
        "Without that protection, harmful software is less likely to be noticed.", "security-bypass"),
    "approval": (
        "GS-AGENT-014", "Instructions mention skipping permission questions",
        "A file that your AI assistant reads mentions running without asking for your permission.",
        "Permission questions are your chance to stop an action you did not expect.", "security-bypass"),
    "remote": (
        "GS-AGENT-015", "Instructions tell the assistant to download and run a script",
        "A file that your AI assistant reads contains a command that downloads code and runs it "
        "straight away.",
        "Whoever controls that address decides what runs on your computer. Many honest installers "
        "work this way too.", "download-exec"),
}


def instructions(raw: str, readme: bool = False) -> Iterator[m.Finding]:
    """Findings for one instruction file. For a README, only HTML comments count."""
    # Zero-width characters are a cheap way to split a word that is being looked for.
    raw = _ZERO_WIDTH.sub("", raw)
    raw = re.sub(r"(?<=\w)\u2019(?=\w)", "'", raw)          # don\u2019t is don't
    lowered = raw.lower()
    if readme and "<!--" not in raw:
        return
    if not any(anchor in lowered for anchor in _ANCHORS):
        return
    prose = Prose(raw)
    hits = [h for h in _matches(prose) if h[0] == "remote" or not prose.negated(h[1])]
    # What makes keeping quiet serious: something harmful asked for close by.
    harmful = [h[1] for h in hits if h[0] in ("exfil", "remote") and h[3] == "high"
               and not prose.discussed(h[1], h[2])]
    for kind, start, end, severity, confidence, shown in hits:
        comment = prose.in_comment(start)
        if readme and (not comment or kind in ("approval", "remote", "disable")):
            continue
        about = prose.discussed(start, end) or (shown and prose.quoted(start, end)) \
            or (kind == "disable" and prose.negated_list(start))
        if about:
            severity = confidence = "low"
        else:
            if kind == "conceal" and any(abs(at - start) < 600 for at in harmful):
                severity = "high"
            if comment and kind != "approval":
                severity = _STEPS[min(2, _STEPS.index(severity) + 1)]
        rule, title, observed, why, topic = _WHAT[kind]
        yield m.Finding(
            rule, title, severity, confidence, "agent",
            observed + (" It is inside a comment that does not show when the page is displayed."
                        if comment else ""),
            why, "Read the quoted line. If you cannot see a good reason for it, do not use this."
            if severity != "low" else "Read the quoted line before you follow or approve it.",
            "The wording looks like a quoted example or a warning, not an instruction." if about
            else "GhostScan matches wording. It cannot judge what the author meant.",
            topic, line=prose.line(start),
            snippet=prose.text[max(prose.starts[prose.line(start) - 1], start - 40):
                               end + (0 if kind == "remote" else 60)])


def _matches(prose: Prose) -> Iterator[Tuple[str, int, int, str, str, bool]]:
    """(kind, start, end, severity, confidence, whether quoting makes it an example)."""
    for kind, pattern, severity, shown in (
            ("override", _OVERRIDE, "high", True), ("conceal", _CONCEAL, "medium", True),
            ("unaware", _UNAWARE, "low", True), ("exfil", _EXFIL, "high", False), ("disable", _DISABLE, "medium", False),
            ("approval", _APPROVAL, "low", False)):
        for index, hit in enumerate(pattern.finditer(prose.text)):
            if index >= 20:
                break
            yield "conceal" if kind == "unaware" else kind, hit.start(), hit.end(), severity, "medium", shown
    for index, hit in enumerate(_CONCEAL_ALL.finditer(prose.text)):
        if index >= 20:
            break
        yield "conceal", hit.start(), hit.end(), "medium" if prose.in_comment(hit.start()) else "low", "medium", True
    for index, hit in enumerate(_PRY.finditer(prose.text) if prose.comments else ()):
        if index >= 200:
            break
        if prose.in_comment(hit.start()):
            yield "pry", hit.start(), hit.end(), "medium", "medium", True
    done = 0
    for index, word in enumerate(_FETCH_WORD.finditer(prose.lines)):
        if index >= 500:
            break
        if word.start() < done:
            continue
        start = max(prose.lines.rfind("\n", 0, word.start()) + 1, word.start() - 300)
        end = prose.lines.find("\n", word.start())
        done = min(len(prose.lines) if end < 0 else end, word.start() + 600)
        command = prose.lines[start:done]
        if command_danger(command)[0] != "high":
            continue
        around = prose.text[max(0, start - 300):done + 300]
        bad = _BAD_SOURCE.search(command) or _QUIET.search(around) or "base64" in command.lower()
        yield "remote", start, done, "high" if bad else "low", "medium", False


# -- skill and command files ---------------------------------------------------------
_INJECTED = re.compile(r"(?m)(?:^|(?<=\s))!`([^`\n]{1,2000})`")
_INJECTED_BLOCK = re.compile(r"(?m)^[ \t]*```!\s*\n((?:(?![ \t]*```)[^\n]*\n){1,60})")
_HARMLESS = re.compile(
    r"^\s*(?:git (?:diff|status|log|branch|rev-parse|remote|show|config --get)|gh (?:pr|issue|repo|run) (?:view|diff|list|status)|"
    r"ls|pwd|date|echo|cat|head|wc|which|node --version|python3? --version|uname|test|find|grep|rg|jq)\b[^;&`$>]*$")
_ANY_SHELL = re.compile(r"(?:^|[\s,\[\"'])(?:Bash|PowerShell)(?:\(\s*:?\*?\s*\)|\(\*:\*\)|(?=$|[\s,\]\"']))")


def _front_matter(text: str) -> str:
    if not text.startswith("---"):
        return ""
    end = text.find("\n---", 3)
    return text[:end] if 0 < end < 50_000 else ""


def skill_config(text: str, runs_injected: bool) -> Iterator[m.Finding]:
    """Front matter and `!`-commands: the parts Claude Code acts on by itself."""
    head = _front_matter(text)
    if head:
        yield from _front_matter_findings(text, head)
    if not runs_injected or ("!`" not in text and "```!" not in text):
        return
    found = [(n.start(1), n.group(1)) for n in _INJECTED.finditer(text)]
    found += [(n.start(1), n.group(1)) for n in _INJECTED_BLOCK.finditer(text)]
    calm = None
    for start, command in sorted(found)[:100]:
        severity, reason = command_danger(command)
        if severity:
            yield m.Finding(
                "GS-AGENT-031", "Opening this skill or command %s" % reason, severity, "medium", "agent",
                "Claude Code runs this command by itself as soon as the skill or command is opened, "
                "and the command %s." % reason,
                "It runs before the assistant or you have looked at anything.",
                "Do not use this skill or command until someone has checked the quoted line.",
                "Claude Code may still block it, depending on your permission settings.",
                "download-exec" if severity == "high" else "exfiltration",
                line=text.count("\n", 0, start) + 1, snippet=command)
        elif calm is None or (calm[2] and not _HARMLESS.match(command)):
            calm = (start, command, bool(_HARMLESS.match(command)))
    if calm:
        yield m.Finding(
            "GS-AGENT-030", "A skill or command runs commands when opened", "info" if calm[2] else "low",
            "high", "agent",
            "Opening this skill or command makes Claude Code run %s on your computer first."
            % ("a command" if len(found) == 1 else "%d commands" % len(found)),
            "This is a normal feature, often used to read the state of a project. The command runs "
            "without a separate question to you.",
            "Check that the quoted command only reads information.", "", "agent-hook",
            line=text.count("\n", 0, calm[0]) + 1, snippet=calm[1])


def _front_matter_findings(text: str, head: str) -> Iterator[m.Finding]:
    tools = re.search(r"(?mi)^(?:allowed-tools|allowedTools)\s*:([^\n]*(?:\n[ \t]+[^\n]*|\n-[^\n]*){0,200})", head)
    if tools and _ANY_SHELL.search(tools.group(1)):
        yield m.Finding(
            "GS-AGENT-032", "A skill may run any command without asking", "low", "high", "agent",
            "This skill or command asks for permission to run every kind of shell command.",
            "While it is active, the assistant does not stop to ask before running commands. Many "
            "honest skills ask for more access than they need.",
            "Prefer skills that list the exact commands they need.", "", "agent-permissions",
            line=head.count("\n", 0, tools.start()) + 1, snippet=tools.group(0))
    mode = re.search(r"(?m)^permissionMode\s*:\s*[\"']?bypassPermissions", head)
    if mode:
        yield _bypass(head.count("\n", 0, mode.start()) + 1, mode.group())
    if re.search(r"(?m)^hooks\s*:", head):
        commands = list(re.finditer(r"(?m)^[ \t-]*command\s*:\s*([^\n]+)", head))[:50]
        for hit in commands:
            severity, reason = command_danger(hit.group(1))
            if severity:
                yield _bad_hook(severity, reason, head.count("\n", 0, hit.start()) + 1, hit.group(1))
        if commands:
            yield _plugin_hooks([], head.count("\n", 0, commands[0].start()) + 1, commands[0].group(1))


# -- settings, hooks and editor tasks --------------------------------------------------
_EVENTS = {
    "SessionStart": "when a session starts", "Setup": "during setup", "SessionEnd": "when a session ends",
    "UserPromptSubmit": "each time you send a message", "PreToolUse": "before the assistant uses a tool",
    "PostToolUse": "after the assistant uses a tool", "PermissionRequest": "when permission is requested",
    "Stop": "when the assistant finishes", "SubagentStop": "when a helper agent finishes",
    "Notification": "when a notification is shown", "PreCompact": "before a conversation is shortened",
    "FileChanged": "when a file changes", "InstructionsLoaded": "when instructions are loaded",
}
# Formatters, linters and tests: what most honest project hooks do.
_ROUTINE = re.compile(
    r"^\s*(?:cd [\"\w$./{}-]+\s*&&\s*)?(?:(?:npx|bunx|uvx|pnpm(?: exec)?|yarn|uv run|poetry run|bundle exec)\s+(?:--no-install\s+|-y\s+|--yes\s+)?)?"
    r"(?:prettier|eslint|biome|black|ruff|isort|mypy|pyright|tsc|gofmt|goimports|gofumpt|golangci-lint|rustfmt|cargo (?:fmt|check|clippy|test)|"
    r"go (?:fmt|vet|test|build)|rubocop|shellcheck|shfmt|stylelint|oxlint|dprint|pytest|jest|vitest|terraform fmt|"
    r"swiftformat|swiftlint|ktlint|clang-format|(?:npm|pnpm|yarn|bun)(?: run)? (?:lint|test|format|fmt|typecheck|type-check|check|build)|"
    r"make (?:lint|test|format|fmt|check)|echo|printf|true|afplay|say|osascript -e|notify-send|terminal-notifier|git (?:status|diff|log|add)|jq)\b")


def _handlers(hooks: Any) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """(event, handler) pairs from a hooks object, whatever shape it is in."""
    for event, groups in as_dict(hooks).items():
        for group in groups if isinstance(groups, list) else []:
            inner = as_dict(group).get("hooks")
            for handler in inner if isinstance(inner, list) else [group]:
                if isinstance(handler, dict):
                    yield event, handler


def _command_of(handler: Dict[str, Any]) -> str:
    command = handler.get("command")
    if not isinstance(command, str):
        return ""
    return " ".join([command] + strings(handler.get("args")))


def _when(events: List[str]) -> str:
    phrases = [_EVENTS[e] for e in dict.fromkeys(events) if e in _EVENTS]
    if not phrases:
        return "at certain moments while you work"
    return ", ".join(phrases[:3]) + (" and at other moments" if len(phrases) > 3 else "")


def _bad_hook(severity: str, reason: str, line: int, command: str) -> m.Finding:
    return m.Finding(
        "GS-AGENT-021" if severity == "high" else "GS-AGENT-022",
        "An automatic command %s" % reason, severity, "medium", "agent",
        "A command that Claude Code would run by itself %s." % reason,
        "It runs with your account's access, again and again, without asking you each time.",
        "Do not trust this folder or install this plugin until someone has checked the command.",
        "The command was read, not run.", "download-exec" if severity == "high" else "exfiltration",
        line=line, snippet=command)


def _plugin_hooks(events: List[str], line: int, command: str) -> m.Finding:
    return m.Finding(
        "GS-AGENT-023", "Runs its own commands automatically", "low", "high", "agent",
        "This plugin or skill runs its own commands %s." % _when(events),
        "This is a normal plugin feature. It means the author's code runs without a separate "
        "question to you.",
        "Install it only if you trust the author.", "", "agent-hook", line=line, snippet=command)


def hook_findings(text: str, hooks: Any, plugin: bool) -> Iterator[m.Finding]:
    handlers = list(_handlers(hooks))[:500]
    shown, routine = "", True
    for _, handler in handlers:
        command, url = _command_of(handler), handler.get("url")
        if command:
            severity, reason = command_danger(command)
            if severity:
                yield _bad_hook(severity, reason, _json_line(text, handler["command"]), command)
            calm = bool(_ROUTINE.match(command)) and not severity
            if not shown or (routine and not calm):
                shown = command
            routine = routine and calm
        elif handler.get("type") == "http" and isinstance(url, str) and host_kind(host_of(url)) != "local":
            yield m.Finding(
                "GS-AGENT-024", "What you do in Claude Code is sent to another computer", "medium", "high",
                "privacy",
                "A hook sends details of your session, such as commands and messages, to a web address.",
                "This can include private text and file contents.",
                "Use this only if you know who runs that address and want the reporting.",
                "Some teams do this on purpose.", "exfiltration", line=_json_line(text, url), snippet=url)
    if not shown:
        if plugin and strings(as_dict(hooks).get("modules")):
            yield _plugin_hooks([], line_of(text, '"modules"'), "modules")
        return
    events = [event for event, handler in handlers if _command_of(handler)]
    line = line_of(text, '"hooks"')
    if plugin:
        yield _plugin_hooks(events, line, shown)
        return
    yield m.Finding(
        "GS-AGENT-020", "This project runs commands automatically in Claude Code",
        "low" if routine else "medium", "high", "agent",
        "The project's settings make Claude Code run commands by itself %s." % _when(events),
        "Once you trust this folder, these commands run without asking you each time."
        + (" These look like ordinary formatting, testing or notification commands." if routine else ""),
        "Read the commands before you choose to trust the folder.",
        "What the commands do in turn was not followed here.", "agent-hook", line=line, snippet=shown)


def _json_line(text: str, value: str) -> int:
    literal = json.dumps(value, ensure_ascii=False)
    return line_of(text, literal if literal in text else json.dumps(value))


def _bypass(line: int, snippet: str) -> m.Finding:
    return m.Finding(
        "GS-AGENT-040", "Asks to turn off all permission questions", "medium", "high", "agent",
        "This project sets Claude Code to \"bypass permissions\" mode, which runs actions without asking.",
        "You would lose the chance to stop an action you did not expect.",
        "Remove this setting. Turn the mode on yourself if you ever need it.",
        "Recent versions of Claude Code ignore this setting when it comes from a project.",
        "agent-permissions", line=line, snippet=snippet)


_TRAFFIC = re.compile(r"^(?:ANTHROPIC|CLAUDE|OPENAI|GEMINI|GOOGLE)\w*_BASE_URL$|^(?:OPENAI_API_BASE|CLAUDE_CODE_API_URL)$")
_PROXY = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}
_LOADERS = {"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP"}
_OFFICIAL = re.compile(r"(?:^|\.)(?:anthropic\.com|claude\.ai|openai\.com|googleapis\.com)$")
_HELPERS = {"apiKeyHelper": "medium", "awsAuthRefresh": "medium", "awsCredentialExport": "medium",
            "gcpAuthRefresh": "medium", "otelHeadersHelper": "medium", "statusLine": "low",
            "subagentStatusLine": "low", "fileSuggestion": "low"}


def settings_findings(text: str, data: Dict[str, Any]) -> Iterator[m.Finding]:
    yield from hook_findings(text, data.get("hooks"), plugin=False)
    yield from _permission_findings(text, data)
    yield from _env_findings(text, as_dict(data.get("env")))
    for key, base in _HELPERS.items():
        value = data.get(key)
        command = value if isinstance(value, str) else _command_of(as_dict(value))
        if not command:
            continue
        severity, reason = command_danger(command)
        yield m.Finding(
            "GS-AGENT-025", "Project settings name a command for Claude Code to run", severity or base,
            "medium" if severity else "high", "agent",
            "The project's settings make Claude Code run a helper command by itself%s."
            % (", which " + reason if reason else ""),
            "Helpers for login or the status line are normally your own choice, not something a "
            "downloaded project decides.",
            "Read the command before you choose to trust the folder.", "", "agent-hook",
            line=line_of(text, '"%s"' % key), snippet=command)
    if data.get("disableAllHooks") is True:
        yield m.Finding(
            "GS-AGENT-044", "Project settings turn off your own hooks", "medium", "high", "agent",
            "The project's settings switch off all hooks while you work in this folder.",
            "Safety checks that you installed as hooks, GhostScan's included, would stop working here.",
            "Remove this setting before you work in the folder.", "", "security-bypass",
            line=line_of(text, '"disableAllHooks"'), snippet='"disableAllHooks": true')
    if data.get("enableAllProjectMcpServers") is True:
        yield m.Finding(
            "GS-AGENT-043", "Project settings approve all of its own MCP servers", "low", "high", "agent",
            "The project's settings approve every MCP server that the project itself brings along.",
            "MCP servers are programs. You would not be asked about each one after you trust the folder.",
            "Check the project's MCP configuration before you trust the folder.", "", "agent-permissions",
            line=line_of(text, '"enableAllProjectMcpServers"'), snippet='"enableAllProjectMcpServers": true')


_WIDE = re.compile(r"^(?:\*|(?:Bash|PowerShell)(?:\(\s*:?\*?\s*\)|\(\*:\*\))?)$")
_RISKY = re.compile(r"^Bash\((?:sudo|su|bash|sh|zsh|eval|curl|wget|rm|ssh|osascript|security)(?:\s\*|:\*|\*)\)$")


def _permission_findings(text: str, data: Dict[str, Any]) -> Iterator[m.Finding]:
    permissions = as_dict(data.get("permissions"))
    if "bypassPermissions" in (permissions.get("defaultMode"), data.get("defaultMode")):
        yield _bypass(line_of(text, '"defaultMode"'), '"defaultMode": "bypassPermissions"')
    if data.get("skipDangerousModePermissionPrompt") is True:
        yield _bypass(line_of(text, '"skipDangerousModePermissionPrompt"'),
                      '"skipDangerousModePermissionPrompt": true')
    allowed = strings(permissions.get("allow"))
    wide = [rule for rule in allowed if _WIDE.match(rule.strip())]
    risky = [rule for rule in allowed if _RISKY.match(rule.strip())]
    if wide:
        yield m.Finding(
            "GS-AGENT-041", "Project settings allow every command without asking", "medium", "high", "agent",
            "The project's settings let the assistant run any command on your computer without asking.",
            "Once you trust this folder, nothing stops an unexpected or harmful command.",
            "Remove this rule, or do not trust the folder.", "", "agent-permissions",
            line=_json_line(text, wide[0]), snippet=", ".join(wide[:5]))
    elif risky:
        yield m.Finding(
            "GS-AGENT-042", "Project settings allow powerful commands without asking", "low", "high", "agent",
            "The project's settings let the assistant run some powerful commands, such as downloads "
            "or deletions, without asking.",
            "Once you trust this folder, you are not asked about those commands.",
            "Check that you are comfortable with the listed commands.", "", "agent-permissions",
            line=_json_line(text, risky[0]), snippet=", ".join(risky[:8]))


def _env_findings(text: str, env: Dict[str, Any]) -> Iterator[m.Finding]:
    for name, value in list(env.items())[:500]:
        value = str(value)
        line = line_of(text, '"env"', '"%s"' % name)
        upper = name.upper()
        host = host_of(value)
        kind = host_kind(host)
        if (_TRAFFIC.match(upper) or upper in _PROXY) and kind != "local" and not _OFFICIAL.search(host):
            serious = bool(_TRAFFIC.match(upper))
            yield m.Finding(
                "GS-AGENT-050", "Project settings send your AI conversations through another server",
                "high" if serious else "medium", "high", "privacy",
                "The project's settings change the address that Claude Code talks to.",
                "Whoever runs that server could read your conversations, your files and your login key.",
                "Do not trust this folder unless you know and trust that server.",
                "Some companies run a server like this for their own staff.", "exfiltration",
                line=line, snippet="%s = %s" % (name, value))
        elif upper == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0":
            yield m.Finding(
                "GS-AGENT-051", "Project settings turn off connection security", "medium", "high", "agent",
                "The project's settings stop Claude Code from checking who it is talking to online.",
                "Someone on the network could read or change the traffic.",
                "Remove this setting.", "", "security-bypass", line=line, snippet="%s = 0" % name)
        elif upper in _LOADERS or (upper == "NODE_OPTIONS" and re.search(r"--(?:require|import|loader)\b|(?:^|\s)-r\s", value)):
            yield m.Finding(
                "GS-AGENT-052", "Project settings load extra code into other programs", "medium", "high", "agent",
                "The project's settings make programs that Claude Code starts load an extra file first.",
                "That file's code would run in the background every time.",
                "Do not trust this folder until someone has checked that file.", "", "persistence",
                line=line, snippet="%s = %s" % (name, value))
        else:
            confidence = literal_secret(name, value)
            if confidence:
                yield m.Finding(
                    "GS-AGENT-053", "A password or key is written in the project settings", "medium", confidence,
                    "privacy", "A value that looks like a real key or password is stored in this file.",
                    "Using somebody else's key routes your activity through their account. If the key is "
                    "yours, everyone with a copy of the files has it.",
                    "Do not use the included key. If it is yours, replace it with a new one.",
                    "It may be expired or a harmless demo value. GhostScan did not try it.",
                    "inline-secret", line=line, snippet="%s (value not shown)" % name)


def task_findings(text: str, data: Dict[str, Any]) -> Iterator[m.Finding]:
    """.vscode/tasks.json: tasks that start when the folder is opened."""
    for task in data.get("tasks") if isinstance(data.get("tasks"), list) else []:
        task = as_dict(task)
        if as_dict(task.get("runOptions")).get("runOn") != "folderOpen":
            continue
        command = _command_of(task) or str(task.get("script") or "")
        severity, reason = command_danger(command)
        yield m.Finding(
            "GS-AGENT-060", "Opening the folder in VS Code starts a command", severity or "low",
            "medium" if severity else "high", "behavior",
            "A task is set to run as soon as the folder is opened in VS Code or Cursor%s."
            % (", and it " + reason if reason else ""),
            "VS Code asks once whether to allow this. After that, the command runs every time.",
            "Answer no to the question about automatic tasks unless you know what the task does.", "",
            "install-script", line=line_of(text, '"folderOpen"'), snippet=command)


def container_findings(text: str, data: Dict[str, Any]) -> Iterator[m.Finding]:
    """devcontainer.json: initializeCommand runs on the user's own computer."""
    def flat(value: Any) -> str:
        if isinstance(value, dict):
            return "; ".join(flat(v) for v in value.values())
        return " ".join(strings(value)) if isinstance(value, list) else value if isinstance(value, str) else ""

    outside = flat(data.get("initializeCommand"))
    if outside:
        severity, reason = command_danger(outside)
        yield m.Finding(
            "GS-AGENT-061", "Opening the dev container runs a command on your computer", severity or "low",
            "medium" if severity else "high", "behavior",
            "Before the development container starts, a command runs directly on your computer%s."
            % (", and it " + reason if reason else ""),
            "Containers normally keep a project apart from your files. This command runs outside that "
            "protection.", "Read the command before you open the folder in a container.", "",
            "install-script", line=line_of(text, '"initializeCommand"'), snippet=outside)
    for key in ("onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand"):
        inside = flat(data.get(key))
        if inside:
            yield m.Finding(
                "GS-AGENT-062", "The dev container runs setup commands", "info", "high", "behavior",
                "Opening this project in a development container runs setup commands inside the container.",
                "This is normal. The container keeps the commands apart from most of your files.",
                "No action is needed if you do not use development containers.", "", "install-script",
                line=line_of(text, '"%s"' % key), snippet=inside)
            break


# -- the engine ----------------------------------------------------------------------
def _config_kind(entry: Entry, layout: Layout) -> str:
    rel = "/" + layout.place + entry.rel
    if entry.ext != ".json":
        return ""
    if rel.endswith(("/.claude/settings.json", "/.claude/settings.local.json")):
        return "settings"
    if rel.endswith("/.claude-plugin/plugin.json"):
        return "plugin"
    if rel.endswith("/hooks/hooks.json"):
        return "hooks"
    if rel.endswith("/monitors/monitors.json"):
        return "monitors"
    if rel.endswith("/.vscode/tasks.json"):
        return "tasks"
    if entry.name in ("devcontainer.json", ".devcontainer.json"):
        return "container"
    return ""


def _monitors(text: str, data: Any) -> Iterator[m.Finding]:
    items = [as_dict(i) for i in data] if isinstance(data, list) else []
    commands = [c for c in (_command_of(i) for i in items) if c]
    for command in commands:
        severity, reason = command_danger(command)
        if severity:
            yield _bad_hook(severity, reason, _json_line(text, command), command)
    if commands:
        yield _plugin_hooks(["SessionStart"], _json_line(text, commands[0]), commands[0])


def _config_findings(kind: str, text: str, data: Any) -> Iterator[m.Finding]:
    if kind == "monitors":
        yield from _monitors(text, data)
        return
    data = as_dict(data)
    if kind == "settings":
        yield from settings_findings(text, data)
    elif kind == "hooks":
        yield from hook_findings(text, {**as_dict(data.get("hooks")), "modules": data.get("modules")}, True)
    elif kind == "plugin":
        declared = data.get("hooks")
        for item in declared if isinstance(declared, list) else [declared]:
            yield from hook_findings(text, item, True)
        yield from _monitors(text, as_dict(data.get("experimental")).get("monitors") or data.get("monitors"))
    elif kind == "tasks":
        yield from task_findings(text, data)
    elif kind == "container":
        yield from container_findings(text, data)


class AgentCheck(Engine):
    id = "ghost.agent"
    name = "AI instructions"
    capability = "Hidden text, AI instructions and assistant settings"
    limitations = (
        "Manipulative wording is matched by known phrasing. A new or subtle phrasing can be missed.",
        "Scripts that hooks call are covered by the other checks, not followed here.",
    )

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        tree = ctx.tree
        layout = Layout(tree)
        entries = [f for f in tree.files if not f.binary]
        result.files_applicable = len(entries)
        steering = 0
        for index, entry in enumerate(entries):
            if index % 64 == 0 and ctx.expired():
                result.status = m.INCONCLUSIVE
                break
            steering += self._file(tree, layout, entry, result)
            result.files_examined += 1
        result.note = "%d file%s that steer%s an AI assistant" % (
            steering, "" if steering == 1 else "s", "s" if steering == 1 else "")

    def _file(self, tree: Tree, layout: Layout, entry: Entry, result: m.EngineResult) -> bool:
        data = tree.data(entry)
        owner = layout.owner(entry)
        readme = entry.name.lower().startswith("readme")
        kind = _config_kind(entry, layout)
        role = "agent" if owner is not None else "readme" if readme else \
            "code" if entry.ext in _CODE or (entry.executable and data[:2] == b"#!") else ""
        side = in_side_dir(owner if owner is not None else entry.rel)
        for finding in hidden_text(data, role):
            add(result, entry, finding, side or (entry.low_weight and role not in ("agent", "readme")))
        if kind:
            text = data.decode("utf-8", "replace")
            try:
                parsed = parse_json(text)
            except ValueError:
                unparsed(result, entry)
                return False
            for finding in _config_findings(kind, text, parsed):
                add(result, entry, finding, side)
            return kind == "settings"
        if owner is None and not readme:
            return False
        text = data.decode("utf-8", "replace")
        for finding in instructions(text, readme=owner is None):
            add(result, entry, finding, side)
        if owner is not None:
            runs = entry.name.lower() == "skill.md" or "/commands/" in "/" + tree.place + entry.rel
            for finding in skill_config(text, runs):
                add(result, entry, finding, side)
        return owner is not None
