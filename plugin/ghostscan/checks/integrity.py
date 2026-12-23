"""Do the files match what was published, and is anything set to run or hidden in plain sight?

Checksums, links that leave the folder, git settings and hooks that run commands, and
compiled programs. Git metadata is read as text: running git here could trigger it.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import re
import shlex
import stat
from typing import Dict, Iterator, List, Optional, Tuple

from .. import model as m
from ..engine import Context, Engine
from ..walk import Entry, Tree
from .code import AUTO, SHELL, inspect, language

_SUMS_NAME = re.compile(r"(?:^(?:sha(?:256|512)sums?|checksums?)(?:[._-].*)?$)|(?:[._-](?:checksums?|sha(?:256|512)sums?)\.txt$)", re.I)
_SUMS_EXTS = {".sha256": 64, ".sha512": 128, ".sha256sum": 64, ".sha512sum": 128}
_GNU_LINE = re.compile(r"^([0-9a-fA-F]{64}|[0-9a-fA-F]{128})(?:\s+\*?(\S.{0,400}?))?\s*$")
_BSD_LINE = re.compile(r"^SHA(256|512)\s?\((.{1,400})\)\s?=\s?([0-9a-fA-F]{64,128})\s*$")
_TEST_DIR = re.compile(r"(^|/)(tests?|testing|__tests__|spec|specs|fixtures?|testdata|corpus)/", re.I)

_DOCUMENT_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".pdf", ".txt", ".md", ".csv", ".json",
                  ".yml", ".yaml", ".xml", ".html", ".css", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".mp3",
                  ".mp4", ".mov", ".wav", ".woff", ".woff2", ".ttf", ".otf", ".log"}
_DOUBLE_EXT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|csv)\s*\.(?:exe|scr|com|pif|bat|cmd|command|app|js|vbs|ps1)$", re.I)
_MAX_PROGRAMS = 20                 # listed one by one
_LIBRARY = re.compile(r"\.(?:so(?:\.\d+)*|dylib|dll|node|pyd|a|o|lib|obj|jnilib|bundle|pcm|swiftmodule)$", re.I)

# -- git settings ---------------------------------------------------------------------------------
# Run by everyday commands such as `git status`, which many tools start on their own.
_RUNS_ALWAYS = re.compile(r"^(?:core\.(?:fsmonitor|sshcommand|pager|gitproxy|askpass|alternaterefscommand)|diff\.external|"
                          r"pager\..+|interactive\.difffilter|uploadpack\.packobjectshook|"
                          r"filter\..+\.(?:clean|smudge|process)|diff\..+\.(?:textconv|command)|merge\..+\.driver|"
                          r"credential\.(?:.+\.)?helper|remote\..+\.(?:uploadpack|receivepack|vcs)|submodule\..+\.update)$")
_RUNS_SOMETIMES = re.compile(r"^(?:core\.editor|sequence\.editor|gpg\.(?:.+\.)?program|(?:difftool|mergetool)\..+\.cmd|"
                             r"alias\..+)$")
_PLAIN_VALUES = {
    "core.fsmonitor": re.compile(r"^(?:true|false|yes|no|on|off|0|1|)$", re.I),
    "core.askpass": re.compile(r"^$"),
}
_SSH_OPTION = re.compile(r"^(?:IdentitiesOnly|StrictHostKeyChecking|UserKnownHostsFile|IdentityFile|IdentityAgent|AddKeysToAgent)[= ][^$`;|&]*$", re.I)
_PAGER = re.compile(r"^(?:|cat|true|false|(?:less|more|most|delta|bat|diff-so-fancy|diff-highlight|riff|moar|difft|nvimpager)(?:\s+[\w=+ -]*)?"
                    r"(?:\s*\|\s*(?:less|delta)(?:\s+[\w=+ -]*)?)?)$")
_EDITOR = re.compile(r"^(?:|(?:[\w ./\\()-]*/)?(?:vim?|nvim|nano|emacs|emacsclient|code|cursor|subl|mate|atom|zed|hx|micro|notepad|"
                     r"windsurf|codium|gvim|mvim|idea|webstorm|pycharm)(?:\.exe)?(?:\s+-[\w=-]+)*)$", re.I)
_CREDENTIAL = re.compile(r"^(?:|osxkeychain|store|manager(?:-core)?|wincred|libsecret|gnome-keyring|cache(?:\s+--timeout[= ]\d+)?|"
                         r"oauth|!(?:\S*/)?(?:gh|glab) auth git-credential|"
                         r"/(?:usr|opt|Library|Applications)/[\w./ -]*git-credential-[\w-]+)$")
_LFS = re.compile(r"^git-lfs (?:clean|smudge|filter-process)(?: (?:--|--skip|%f))*$")


def git_settings(text: str) -> Iterator[Tuple[str, str, int]]:
    """(lowercase key, value, line) the way git reads them, including tricks such as
    a setting on the section line, which general INI parsers silently drop."""
    section = ""
    for number, line in _joined(text):
        line = line.strip()
        if "=" not in line and not line.startswith("["):        # a bare name is a yes/no setting and runs nothing
            continue
        header = re.match(r"^\[\s*([\w.-]+)(?:\s+\"((?:\\.|[^\"\\])*)\")?\s*\]\s*", line)
        if header:
            section = header.group(1).lower() + ("." + header.group(2) if header.group(2) is not None else "")
            line = line[header.end():]
        pair = re.match(r"^([A-Za-z][\w-]*)\s*(?:=\s*(.*))?$", line)
        if section and pair:
            yield "%s.%s" % (section, pair.group(1).lower()), _value(pair.group(2) or ""), number


def _joined(text: str) -> Iterator[Tuple[int, str]]:
    pending, start = "", 0
    for number, line in enumerate(text.splitlines(), 1):
        start = start or number
        if line.endswith("\\") and not line.endswith("\\\\"):
            pending += line[:-1]
            continue
        yield start, pending + line
        pending, start = "", 0
    if pending:
        yield start, pending


def _value(raw: str) -> str:
    """Strip comments outside quotes, then the quotes."""
    out, quoted, i = [], False, 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            out.append({"n": "\n", "t": "\t"}.get(raw[i + 1], raw[i + 1]))
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        elif ch in "#;" and not quoted:
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out).strip()


def _plain_ssh(value: str) -> bool:
    """`ssh -i key -o IdentitiesOnly=yes` and nothing that starts another program."""
    if re.search(r"[;|&`$<>\n]", value):
        return False
    try:
        words = shlex.split(value)
    except ValueError:
        return False
    if not words or posixpath.basename(words[0]) not in ("ssh", "ssh.exe"):
        return False
    at = 1
    while at < len(words):
        if words[at] in ("-4", "-6", "-T", "-q", "-v"):
            at += 1
            continue
        if words[at] not in ("-i", "-p", "-l", "-o") or at + 1 >= len(words) \
                or words[at] == "-o" and not _SSH_OPTION.match(words[at + 1]):
            return False
        at += 2
    return True


def _git_grade(key: str, value: str) -> Optional[str]:
    """Severity of one setting, or None when it is ordinary."""
    if len(key) > 300 or len(value) > 1000:              # no honest setting is this long
        key, value = key[:300], value[:1000] + " ..."
    name = re.sub(r"\..*\.", ".", key) if key.count(".") > 1 else key
    if key == "core.hookspath":
        if not value:
            return None
        return "low" if re.match(r"^(?:\./)?(?:\.husky|\.githooks|\.hooks|hooks|githooks|\.lefthook)(?:/_)?/?$", value) else "medium"
    if key == "core.sshcommand" and _plain_ssh(value):
        return None
    if _RUNS_ALWAYS.match(key):
        plain = _PLAIN_VALUES.get(key)
        if plain is None:
            if name.endswith("pager") or key.startswith("pager.") or name == "interactive.difffilter":
                plain = _PAGER
            elif name == "credential.helper":
                plain = _CREDENTIAL
            elif key.startswith("filter."):
                plain = _LFS
            elif name == "merge.driver":
                plain = re.compile(r"^true$")
            elif name == "submodule.update":
                plain = re.compile(r"^(?!!)")
            elif name in ("remote.uploadpack", "remote.receivepack"):
                plain = re.compile(r"^(?:git-(?:upload|receive)-pack|)$")
        if plain is not None and plain.match(value) or not value:
            return None
        return "high"
    if _RUNS_SOMETIMES.match(key):
        if key.startswith("alias."):
            return "medium" if value.startswith("!") and not re.match(r"^!git\s[\w ./:@{}~^=\"'$-]*$", value) else None
        if name.endswith("editor"):
            return None if _EDITOR.match(value) else "medium"
        if name == "gpg.program":
            return None if re.match(r"^(?:|(?:/[\w.-]+)*/?(?:gpg2?|gpgsm|ssh-keygen|op-ssh-sign|smimesign|gitsign))$", value) else "medium"
        return "low"
    if key in ("include.path",) or re.match(r"^includeif\..+\.path$", key):
        return "medium"
    if key == "protocol.ext.allow" and value.lower() == "always":
        return "medium"
    return None


def _git_config_findings(text: str, path: str) -> List[m.Finding]:
    out = []
    for key, value, line in git_settings(text):
        severity = _git_grade(key, value)
        if severity is None:
            continue
        include = key.startswith("include")
        out.append(m.Finding(
            "GS-INTEG-004", "Git settings in this folder run a command", severity, "medium" if include else "high", "integrity",
            "This folder's own Git settings point to %s." % ("another settings file" if include else "a command or script"),
            "Git runs it when you, your editor or an AI assistant uses Git here. Settings like this never arrive with a normal "
            "git clone, so someone added them by hand.",
            "If you did not set this yourself, delete the .git folder and download a fresh copy with git clone.",
            "It may be your own setting if you have worked in this folder before.",
            "git-config-exec", path, line, "%s = %s" % (key[:200], value[:200])))
    return out


# -- hooks -----------------------------------------------------------------------------------------------
_LFS_HOOK = re.compile(r"^(?:#.*|\s*|command -v git-lfs\b.*|git lfs (?:pre-push|post-checkout|post-commit|post-merge) \"\$@\"|\{ .*git-lfs.*|exit \d)$")


def _hook_findings(tree: Tree) -> Tuple[int, List[m.Finding]]:
    folder = os.path.join(tree.base, ".git", "hooks")
    if tree.single_file or os.path.islink(os.path.join(tree.base, ".git")) or os.path.islink(folder):
        return 0, []
    try:
        names = sorted(os.listdir(folder))[:200]
    except OSError:
        return 0, []
    seen, out = 0, []
    for name in names:
        if name.endswith(".sample"):
            continue
        full = os.path.join(folder, name)
        try:
            info = os.lstat(full)
            if stat.S_ISREG(info.st_mode):
                with open(full, "rb") as handle:
                    data = handle.read(200_000)
            elif stat.S_ISLNK(info.st_mode):
                data = b""
            else:
                continue
        except OSError:
            continue
        seen += 1
        if data and all(_LFS_HOOK.match(line) for line in data.decode("utf-8", "replace").splitlines()):
            continue
        rel = ".git/hooks/" + name
        lang = _hook_language(data)
        risky = [f for f in inspect(data, rel, lang, AUTO) if f.severity in ("critical", "high", "medium")]
        out += risky
        known = re.search(rb"generated by pre-commit|\blefthook\b|\bhusky\b|simple-git-hooks|overcommit", data)
        out.append(m.Finding(
            "GS-INTEG-005", "A Git hook is already switched on", "low" if known and not risky else "medium", "high", "integrity",
            "The .git/hooks folder contains a script that is not one of Git's inactive examples.",
            "Git runs it on its own, for example when you commit. Hooks never arrive with a normal git clone.",
            "If you did not add it, delete the .git folder and download a fresh copy with git clone.",
            "It may come from a tool you used in this folder.", "git-config-exec", rel))
    return seen, out


def _hook_language(data: bytes) -> str:
    return language(Entry("hook", "", len(data), True), data[:100]) or SHELL


# -- the check ---------------------------------------------------------------------------------------------
class IntegrityCheck(Engine):
    id = "ghost.integrity"
    name = "File integrity"
    capability = "Checksums, links, Git settings and compiled files"
    limitations = (
        "A matching checksum shows a file is undamaged. It does not prove who made it.",)

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        tree = ctx.tree
        result.files_applicable = result.files_examined = len(tree.files)
        self._links(tree, result)
        result.findings += _git_config_findings(tree.git_file("config"), ".git/config")
        result.findings += _git_config_findings(tree.git_file("config.worktree"), ".git/config.worktree")
        result.findings += _hook_findings(tree)[1]
        self._embedded_repositories(tree, result)
        self._binaries(ctx, result)
        self._checksums(ctx, result)

    @staticmethod
    def _links(tree: Tree, result: m.EngineResult) -> None:
        for rel, target in tree.escaping_symlinks:
            private = re.search(r"(?:^|/)\.(?:ssh|aws|gnupg|config|npmrc|netrc|kube|docker)(?:/|$)|^/etc/|Keychains",
                                target.replace("\\", "/"))
            result.findings.append(m.Finding(
                "GS-INTEG-003", "A link points outside this folder", "high" if private else "medium", "high", "integrity",
                "A file here is really a link to a location outside the project.",
                "Programs that read or write it would touch your own files instead."
                + (" This one points to a place that holds private settings or keys." if private else ""),
                "Delete the link, or ask the author why it is there.",
                "Some developers create such links for their own setup.", "symlink-escape", rel, 0, "links to " + target))

    @staticmethod
    def _embedded_repositories(tree: Tree, result: m.EngineResult) -> None:
        """A bare repository can be committed as ordinary files, settings included."""
        for entry in tree.files:
            if entry.name != "HEAD":
                continue
            folder = posixpath.dirname(entry.rel)
            config = tree.get(posixpath.join(folder, "config"))
            if config is None or not tree.data(entry).startswith((b"ref: ", b"0", b"1")):
                continue
            for finding in _git_config_findings(tree.text(config), config.rel):
                finding.why = "Git runs it when a tool uses Git inside that subfolder. The settings came with the project."
                finding.action = "Do not open that subfolder in an editor or terminal. Ask the author why it is there."
                finding.uncertainty = "Projects that test Git itself sometimes ship folders like this."
                if _TEST_DIR.search(config.rel):
                    finding.severity = finding.confidence = "low"
                result.findings.append(finding)

    # -- compiled files --
    @staticmethod
    def _binaries(ctx: Context, result: m.EngineResult) -> None:
        source = any(t in ctx.types for t in ("javascript", "python", "rust", "go", "ruby", "php", "java"))
        release = "release" in ctx.types and not source
        counted = {True: 0, False: 0}
        for entry in ctx.tree.files:
            if _DOUBLE_EXT.search(entry.name):
                result.findings.append(_disguised(entry, "The file name ends like a document but the file is a program."))
                continue
            if not entry.magic:
                continue
            kind = _program_kind(ctx.tree, entry)
            if not kind:
                continue
            in_tests = bool(_TEST_DIR.search(entry.rel))
            if entry.ext in _DOCUMENT_EXTS:
                finding = _disguised(entry, "The file is named like a picture or document, but it is a compiled program.")
                if in_tests:
                    finding.severity, finding.confidence = "medium", "low"
                result.findings.append(finding)
                continue
            library = bool(_LIBRARY.search(entry.name)) or kind == "java"
            counted[library] += 1
            if counted[library] > _MAX_PROGRAMS:
                continue
            low = library or in_tests or entry.low_weight or release or not source
            result.findings.append(m.Finding(
                "GS-INTEG-006" if not library else "GS-INTEG-007",
                "Contains a compiled library" if library else "Contains a ready-made program", "low" if low else "medium",
                "low" if in_tests else "medium", "missing",
                "A compiled %s is stored next to the source code." % ("library" if library else "program")
                if source else "This is a compiled %s." % ("library" if library else "program"),
                "Compiled files cannot be read like source code, so this review does not cover what it does.",
                "Prefer building it from source, or get it from the project's official download page.",
                "It may be exactly what the source code says it is. GhostScan cannot confirm that.",
                "binary-file", entry.rel))
        for library, rule in ((False, "GS-INTEG-006"), (True, "GS-INTEG-007")):
            more = counted[library] - _MAX_PROGRAMS
            if more > 0:
                result.findings.append(m.Finding(
                    rule, "Contains many more compiled files", "low" if library or not source else "medium", "medium", "missing",
                    "%d more compiled %s are stored in this folder. Only the first %d are listed."
                    % (more, "libraries" if library else "programs", _MAX_PROGRAMS),
                    "Compiled files cannot be read like source code, so this review does not cover what they do.",
                    "If you built this project yourself, these are probably your own build results. Otherwise ask why they are there.",
                    "They may be exactly what the source code says they are.", "binary-file", ""))

    # -- checksums --
    def _checksums(self, ctx: Context, result: m.EngineResult) -> None:
        verified, mismatched, absent = 0, 0, 0
        digests: Dict[Tuple[str, str], Optional[str]] = {}
        for sums in ctx.tree.files:
            if not (_SUMS_NAME.search(sums.name) or sums.ext in _SUMS_EXTS) or sums.binary:
                continue
            for expected, name, line in _published(ctx.tree.text(sums), sums):
                target = _target(ctx.tree, sums, name)
                if target is None:
                    absent += 1
                    continue
                algorithm = "sha256" if len(expected) == 64 else "sha512"
                key = (algorithm, target.rel)
                if key not in digests:
                    digests[key] = _digest(target, algorithm, ctx)
                actual = digests[key]
                if actual is None:
                    result.status = m.INCONCLUSIVE
                    result.limitations.append("Some checksums could not be verified in time.")
                    result.note = _note(verified, mismatched, absent)
                    return
                if actual == expected.lower():
                    verified += 1
                    continue
                mismatched += 1
                low = bool(_TEST_DIR.search(sums.rel))
                result.findings.append(m.Finding(
                    "GS-INTEG-001", "A file does not match its published checksum", "low" if low else "high",
                    "low" if low else "high", "integrity",
                    "The project lists a fingerprint for this file, and the file here has a different one.",
                    "The file was changed, damaged or replaced after the list was made.",
                    "Do not use this file. Download it again from the official source and compare.",
                    "An out-of-date list has the same effect as a tampered file.",
                    "checksum-mismatch", target.rel, 0, "listed in %s, line %d" % (sums.rel, line)))
        result.note = _note(verified, mismatched, absent)


def _disguised(entry: Entry, observed: str) -> m.Finding:
    return m.Finding(
        "GS-INTEG-002", "A program is disguised as a document", "high", "high", "integrity", observed,
        "This is a common way to trick someone into opening a harmful program.",
        "Do not open this file.", "", "binary-file", entry.rel)


def _program_kind(tree: Tree, entry: Entry) -> str:
    """Confirms the leading bytes: "MZ" also starts ordinary words, and Java shares a marker with macOS."""
    data = tree.data(entry)
    if entry.magic == "pe":
        at = int.from_bytes(data[60:64], "little") if len(data) >= 64 else 0
        return "pe" if at and data[at:at + 4] == b"PE\0\0" or at > len(data) and b"\0" in data[:64] else ""
    if data[:4] == b"\xca\xfe\xba\xbe":
        return "java" if int.from_bytes(data[4:8], "big") >= 40 else "mach-o"
    return entry.magic


def _published(text: str, sums: Entry) -> Iterator[Tuple[str, str, int]]:
    """(hash, file name, line) from GNU, BSD and single-hash checksum files."""
    alone = posixpath.splitext(sums.name)[0] if sums.ext in _SUMS_EXTS else ""
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 1000:
            continue
        line = line.strip().lstrip("\ufeff")
        bsd = _BSD_LINE.match(line)
        gnu = None if bsd else _GNU_LINE.match(line)
        if bsd and len(bsd.group(3)) * 4 == int(bsd.group(1)):
            yield bsd.group(3), bsd.group(2), number
        elif gnu and (gnu.group(2) or alone):
            yield gnu.group(1), gnu.group(2) or alone, number


def _target(tree: Tree, sums: Entry, name: str) -> Optional[Entry]:
    folder = posixpath.dirname(sums.rel)
    for base in (folder, ""):
        rel = posixpath.normpath(posixpath.join(base, name.replace("\\", "/")))
        entry = None if rel.startswith(("..", "/")) else tree.get(rel)
        if entry is not None and entry is not sums:
            return entry
    return None


def _digest(entry: Entry, algorithm: str, ctx: Context) -> Optional[str]:
    digest = hashlib.new(algorithm)
    try:
        with open(entry.path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
                if ctx.expired():
                    return None
    except OSError:
        return None
    return digest.hexdigest()


def _note(verified: int, mismatched: int, absent: int) -> str:
    if verified or mismatched:
        text = "%d file%s published checksum" % (verified, " matches its" if verified == 1 else "s match their")
        return text + (", %d do%s not" % (mismatched, "es" if mismatched == 1 else "") if mismatched else "")
    if absent:
        return "checksums are listed, but the files they describe are not here"
    return "no published checksums to compare with"
