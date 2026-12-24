"""Read-only inventory of an artifact. Never follows symlinks, never runs git."""
from __future__ import annotations

import configparser
import hashlib
import os
import re
import stat
import time
from typing import Dict, Iterator, List, Optional, Set, Tuple

SKIP_DIRS = {
    "node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".gradle", "Pods", "DerivedData", ".terraform",
}
MAX_FILES = 50_000
MAX_TEXT = 1_000_000            # bytes inspected per text file
MAX_SCRIPT = 5_000_000          # the same for files that run or steer something
MAX_HASHED = 2_000_000_000      # beyond this only the start of a file is hashed, and nothing is cached
KEEP_IN_MEMORY = 64_000_000

BINARY_MAGIC = (
    (b"\x7fELF", "elf"), (b"MZ", "pe"),
    (b"\xcf\xfa\xed\xfe", "mach-o"), (b"\xce\xfa\xed\xfe", "mach-o"),
    (b"\xca\xfe\xba\xbe", "mach-o"),
)
_LOW_WEIGHT = re.compile(
    r"(^|/)(tests?|testing|__tests__|spec|specs|fixtures?|testdata|docs?|documentation|"
    r"examples?|samples?|benchmarks?|vendor|third_party)(/|$)|"
    r"\.(md|mdx|rst|txt|adoc|html?|csv|ipynb|snap)$|(^|/)test_[^/]*$|[._]test\.[a-z]+$", re.I)


# Read as text whatever the bytes look like: a null byte must not hide a script.
_ALWAYS_TEXT = re.compile(
    r"\.(py|pyi|pth|js|mjs|cjs|jsx|ts|tsx|mts|cts|sh|bash|zsh|fish|command|ps1|psm1|bat|cmd|rb|pl|"
    r"php|lua|go|rs|java|kt|swift|c|h|cc|cpp|cs|md|mdx|mdc|txt|json|jsonc|json5|toml|ya?ml|ini|"
    r"cfg|conf|env|html?|xml|svg|gyp|gypi|lock|mk)$|"
    r"(^|/)(\.[\w.-]*rc|\.cursorrules|\.env[\w.-]*|Makefile|Dockerfile|Gemfile|Rakefile|Pipfile)$", re.I)

# Files that run, configure an install or steer an assistant. Missing part of one matters.
_RUNS = re.compile(
    r"\.(py|pth|js|mjs|cjs|jsx|ts|tsx|mts|cts|sh|bash|zsh|fish|command|ps1|psm1|bat|cmd|rb|pl|php|"
    r"lua|gyp|gypi|mk|mdc|gemspec|cmake|gradle|kts)$|"
    r"(^|/)(package\.json|composer\.json|binding\.gyp|pyproject\.toml|setup\.cfg|pnpm-workspace\.ya?ml|"
    r"\.npmrc|\.yarnrc(\.yml)?|\.envrc|Makefile|GNUmakefile|Rakefile|Gemfile|install|configure|"
    r"CMakeLists\.txt|meson\.build|Dockerfile|Containerfile|Justfile|Taskfile\.ya?ml|Brewfile|Podfile|"
    r"build\.rs|Cargo\.toml|Package\.swift|build\.xml|pom\.xml|"
    r"SKILL\.md|CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|"
    r"copilot-instructions\.md|\.?mcp\.json|hooks\.json|plugin\.json|claude_desktop_config\.json)$|"
    r"(^|/)\.(claude|cursor|vscode|devcontainer)/", re.I)

_CODE = re.compile(r"\.(py|pth|js|mjs|cjs|ts|sh|bash|zsh|command|ps1|bat|cmd|rb|pl|php|lua|node|so|dylib|dll|exe)$", re.I)
_INSTALLED = {"node_modules", ".venv", "venv", "Pods"}


class Entry:
    __slots__ = ("rel", "path", "size", "executable", "binary", "magic", "low_weight", "runs", "digest", "_data")

    def __init__(self, rel: str, path: str, size: int, executable: bool):
        self.rel = rel                # always "/" separated
        self.path = path
        self.size = size
        self.executable = executable
        self.binary = False
        self.magic = ""               # "elf", "pe", "mach-o" or ""
        # Docs, tests and samples: patterns here are usually talked about, not run.
        self.low_weight = bool(_LOW_WEIGHT.search(rel))
        self.runs = bool(_RUNS.search(rel))
        self.digest = ""              # of the content; "" when it was not read to the end
        self._data: Optional[bytes] = None

    @property
    def limit(self) -> int:
        return MAX_SCRIPT if self.runs or self.executable else MAX_TEXT

    @property
    def name(self) -> str:
        return self.rel.rsplit("/", 1)[-1]

    @property
    def ext(self) -> str:
        name = self.name
        return name[name.rfind("."):].lower() if "." in name[1:] else ""

    @property
    def truncated(self) -> bool:
        return self.size > self.limit


def decode(data: bytes) -> str:
    """Text the way a program could read it. Shells skip NUL bytes, so those cannot hide a word.
    With a UTF-16 mark (common for PowerShell) programs differ, so both readings count."""
    plain = data.replace(b"\0", b"")
    if data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        return plain.decode("utf-8", "replace")
    wide, narrow = data.decode("utf-16", "replace"), plain[2:].decode("utf-8", "replace")
    return wide if wide == narrow else wide + "\n" + narrow


class Tree:
    """The inspected artifact. Checks read files only through `data` and `text`."""

    def __init__(self, root: str, deadline: float = float("inf"), place: str = ""):
        self.root = os.path.realpath(root)
        self.shown = ""                     # the archive this was unpacked from, if any
        self.place = place                  # "" or the assistant folder it is about to be put in
        self.single_file = os.path.isfile(self.root)
        self.base = os.path.dirname(self.root) if self.single_file else self.root
        self.deadline = deadline
        self.files: List[Entry] = []
        self.by_rel: Dict[str, Entry] = {}
        self.unproven: List[str] = []       # skipped, with no Git record that they were made here
        self.symlinks: List[Tuple[str, str]] = []     # (rel, target as written)
        self.escaping_symlinks: List[Tuple[str, str]] = []
        self.skipped_dirs: List[str] = []
        self.unreadable: List[str] = []
        self.shipped: Optional[Set[str]] = set()      # None: no Git index to ask
        self.truncated = False        # file limit or deadline reached
        self.cacheable = True
        self.total_bytes = 0
        self.fingerprint = ""
        self._kept = 0
        self._walk()
        self._load()
        if self.shipped is None:
            self.unproven = [d for d in self.skipped_dirs if d.rsplit("/", 1)[-1] in _INSTALLED]

    # -- inventory ---------------------------------------------------------
    def _walk(self) -> None:
        if self.single_file:
            info = os.stat(self.root)
            self._add(os.path.basename(self.root), self.root, info)
            return
        self.shipped = self._shipped_dirs()
        self._scan(self.root, "", True)

    def _git_index(self) -> str:
        """The index of the repository this folder belongs to, also for worktrees and submodules."""
        folder = self.root
        while True:
            git = os.path.join(folder, ".git")
            if os.path.isdir(git) and not os.path.islink(git):
                return os.path.join(git, "index")
            if os.path.isfile(git):
                try:
                    with open(git, "r", encoding="utf-8", errors="replace") as handle:
                        text = handle.read(4096).strip()
                except OSError:
                    return ""
                return os.path.join(folder, text[7:].strip(), "index") if text.startswith("gitdir:") else ""
            parent = os.path.dirname(folder)
            if parent == folder:
                return ""
            folder = parent

    def _shipped_dirs(self) -> Optional[Set[str]]:
        """Folders such as node_modules are skipped as local clutter, unless the
        repository itself delivers them. The Git index lists what it delivers."""
        path = self._git_index()
        try:
            if not os.path.isfile(path) or os.path.islink(path) or os.path.getsize(path) > 200_000_000:
                return None
            with open(path, "rb") as handle:
                index = handle.read()
        except OSError:
            return None
        # Version 4 leaves out what a path shares with the one before it.
        cut = range(4) if index[4:8] == b"\0\0\0\4" else range(1)
        return {name for name in SKIP_DIRS if any(name[n:].encode() + b"/" in index for n in cut)}

    def _missed(self, error: OSError) -> None:
        name = os.path.relpath(error.filename or self.root, self.root)
        self.unreadable.append(name.replace(os.sep, "/"))

    def _scan(self, top: str, base: str, follow: bool) -> None:
        """`base` is the name under which `top` appears; differs only behind a link."""
        for current, dirs, names in os.walk(top, onerror=self._missed, followlinks=False):
            if len(self.files) >= MAX_FILES or time.monotonic() > self.deadline:
                self.truncated = True
                break
            rel_dir = os.path.relpath(current, top).replace(os.sep, "/")
            prefix = base if rel_dir == "." else base + rel_dir + "/"
            keep = []
            for name in sorted(dirs):
                full = os.path.join(current, name)
                if os.path.islink(full):
                    self._link(prefix + name, full, follow)
                elif name == ".git":
                    self._git_folder(prefix + name, full, bool(prefix))
                elif name in SKIP_DIRS and name not in (self.shipped or ()):
                    self.skipped_dirs.append(prefix + name)
                else:
                    keep.append(name)
            dirs[:] = keep
            for name in sorted(names):
                full = os.path.join(current, name)
                try:
                    info = os.lstat(full)
                except OSError:
                    self.unreadable.append(prefix + name)
                    continue
                if stat.S_ISLNK(info.st_mode):
                    self._link(prefix + name, full, follow)
                elif stat.S_ISREG(info.st_mode):
                    if len(self.files) >= MAX_FILES:
                        self.truncated = True
                        break
                    self._add(prefix + name, full, info)

    def _git_folder(self, rel: str, full: str, nested: bool) -> None:
        """Git keeps no scripts here except hooks, so a script means something was planted."""
        for current, dirs, names in os.walk(full, followlinks=False):
            if time.monotonic() > self.deadline:
                self.truncated = True
                return
            for name in names:
                path = os.path.join(current, name)
                if not _CODE.search(name) or os.path.islink(path) or not os.path.isfile(path) \
                        or len(self.files) >= MAX_FILES:
                    continue
                self._add(rel + path[len(full):].replace(os.sep, "/"), path, os.stat(path))

    def _add(self, rel: str, full: str, info: os.stat_result) -> None:
        entry = Entry(rel, full, info.st_size, bool(info.st_mode & 0o111))
        self.files.append(entry)
        self.by_rel[rel] = entry
        self.total_bytes += info.st_size

    def _link(self, rel: str, full: str, follow: bool) -> None:
        """A link inside the folder counts as the file it points to: tools that open
        `package.json` do not care that the real file has another name."""
        try:
            target = os.readlink(full)
        except OSError:
            self.unreadable.append(rel)
            return
        self.symlinks.append((rel, target))
        resolved = os.path.realpath(full)
        if resolved != self.root and not resolved.startswith(self.root + os.sep):
            self.escaping_symlinks.append((rel, target))
        elif os.path.isfile(resolved):
            if len(self.files) < MAX_FILES:
                self._add(rel, resolved, os.stat(resolved))
            else:
                self.truncated = True
        elif os.path.isdir(resolved) and follow and not (self.root + os.sep).startswith(resolved + os.sep):
            self._scan(resolved, rel + "/", False)       # one level, so loops end here

    # -- content -----------------------------------------------------------
    def _load(self) -> None:
        digest = hashlib.sha256(self.place.encode("utf-8", "surrogateescape"))
        hashed = 0
        for entry in self.files:
            if time.monotonic() > self.deadline:
                self.truncated = True
                break
            digest.update(("%s\0%d\0%d\0" % (entry.rel, entry.size, entry.executable))
                          .encode("utf-8", "surrogateescape"))
            try:
                own = hashlib.sha256()
                with open(entry.path, "rb") as handle:
                    head = handle.read(entry.limit)
                    own.update(head)
                    if hashed > MAX_HASHED:         # still read, but no longer hashed to the end
                        self.cacheable = False
                    elif entry.size > entry.limit:
                        for chunk in iter(lambda: handle.read(1 << 20), b""):
                            own.update(chunk)
                digest.update(own.digest())
                entry.digest = own.hexdigest()[:16] if self.cacheable else ""
            except OSError:
                self.unreadable.append(entry.rel)
                self.cacheable = False
                continue
            hashed += entry.size
            entry.magic = next((kind for magic, kind in BINARY_MAGIC if head.startswith(magic)), "")
            zero = b"\0" in head[:8192]
            if entry.magic == "pe" and not zero:      # a text file that starts with "MZ"
                entry.magic = ""
            wide = head.startswith((b"\xff\xfe", b"\xfe\xff"))     # UTF-16 text
            script = head.startswith(b"#!") or (entry.executable and not entry.ext)
            entry.binary = bool(entry.magic) or (
                zero and not wide and not script and not _ALWAYS_TEXT.search(entry.rel))
            if not entry.binary and self._kept + len(head) <= KEEP_IN_MEMORY:
                entry._data = head
                self._kept += len(head)
        for rel, target in self.symlinks:
            digest.update(("%s\0->%s\0" % (rel, target)).encode("utf-8", "surrogateescape"))
        for rel in self.skipped_dirs:
            digest.update(("%s\0skipped\0" % rel).encode("utf-8", "surrogateescape"))
        for name in ["config", "config.worktree", "HEAD", "info/attributes"] + ["hooks/" + n for n in self.git_hooks()]:
            digest.update(("%s\0%s\0" % (name, self.git_file(name))).encode("utf-8", "surrogateescape"))
        if self.truncated or not self.cacheable:
            self.cacheable = False
            digest.update(os.urandom(16))       # not everything was hashed, so never "the same"
        self.fingerprint = digest.hexdigest()

    def data(self, entry: Entry) -> bytes:
        """The file up to its limit; b"" when unreadable."""
        if entry._data is not None:
            return entry._data
        try:
            with open(entry.path, "rb") as handle:
                return handle.read(entry.limit)
        except OSError:
            return b""

    def text(self, entry: Entry) -> str:
        return decode(self.data(entry))

    def get(self, rel: str) -> Optional[Entry]:
        return self.by_rel.get(rel)

    def root_entry(self, rel: str) -> Optional[Entry]:
        """A file at the top, also when an archive or a download wraps everything in one folder."""
        if rel in self.by_rel:
            return self.by_rel[rel]
        tops = {f.rel.split("/", 1)[0] for f in self.files if "/" in f.rel}
        loose = any("/" not in f.rel for f in self.files)
        return self.by_rel.get("%s/%s" % (tops.pop(), rel)) if len(tops) == 1 and not loose else None

    def text_files(self) -> Iterator[Entry]:
        return (f for f in self.files if not f.binary)

    def named(self, *names: str) -> List[Entry]:
        wanted = set(names)
        return [f for f in self.files if f.name in wanted]

    # -- git metadata, parsed as text: running git here could run repo config --
    def git_file(self, name: str) -> str:
        path = os.path.join(self.base, ".git", name)
        if self.single_file or os.path.islink(path) or not os.path.isfile(path):
            return ""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read(200_000)
        except OSError:
            return ""

    def git_hooks(self) -> List[str]:
        """Hook files that Git would run; the samples it ships with are inactive."""
        folder = os.path.join(self.base, ".git", "hooks")
        if self.single_file or os.path.islink(folder) or os.path.islink(os.path.dirname(folder)):
            return []
        try:
            return sorted(n for n in os.listdir(folder) if not n.endswith(".sample"))[:200]
        except OSError:
            return []

    def git_config(self) -> Dict[str, Dict[str, str]]:
        parser = configparser.RawConfigParser(strict=False, allow_no_value=True)
        try:
            parser.read_string(re.sub(r"(?m)^[ \t]+", "", self.git_file("config")))
        except configparser.Error:
            return {}
        return {name: {k: v or "" for k, v in parser.items(name)} for name in parser.sections()}

    def git_origin(self) -> str:
        return self.git_config().get('remote "origin"', {}).get("url", "")

    def git_commit(self) -> str:
        head = self.git_file("HEAD").strip()
        if head.startswith("ref: "):
            ref = head[5:].strip()
            if ".." in ref or ref.startswith("/"):
                return ""
            sha = self.git_file(ref).strip()
            if not sha:
                match = re.search(r"(?m)^([0-9a-f]{40,64}) %s$" % re.escape(ref),
                                  self.git_file("packed-refs"))
                sha = match.group(1) if match else ""
            head = sha
        return head if re.match(r"^[0-9a-f]{40,64}$", head) else ""


MODEL_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".npy", ".npz", ".h5",
              ".keras", ".onnx", ".safetensors", ".gguf", ".pb", ".tflite", ".dill"}
_MARKERS = {
    "package.json": "javascript", "package-lock.json": "javascript", "yarn.lock": "javascript",
    "pnpm-lock.yaml": "javascript", "bun.lock": "javascript", "uv.lock": "python",
    "poetry.lock": "python", "Pipfile.lock": "python", "Cargo.lock": "rust", "go.sum": "go",
    "Gemfile.lock": "ruby", "composer.lock": "php", "pyproject.toml": "python", "setup.py": "python",
    "setup.cfg": "python", "requirements.txt": "python", "Pipfile": "python",
    "Cargo.toml": "rust", "go.mod": "go", "Gemfile": "ruby", "composer.json": "php",
    "pom.xml": "java", "build.gradle": "java", "SKILL.md": "ai-skill",
    ".mcp.json": "mcp-config", "mcp.json": "mcp-config",
    "claude_desktop_config.json": "mcp-config", "CLAUDE.md": "agent-config",
    "AGENTS.md": "agent-config", ".cursorrules": "agent-config",
    "GEMINI.md": "agent-config", "copilot-instructions.md": "agent-config",
}


def classify(tree: Tree) -> List[str]:
    """Artifact types that decide which engines apply. Order is stable."""
    types: Set[str] = set()
    if not tree.single_file:
        types.add("repository")
    for entry in tree.files:
        marker = _MARKERS.get(entry.name)
        if marker:
            types.add(marker)
        if entry.ext in MODEL_EXTS or (entry.ext == ".bin" and "model" in entry.name.lower()):
            types.add("ai-model")
        if entry.magic:
            types.add("binary")
        if entry.name.upper().startswith(("SHA256SUMS", "SHA512SUMS", "CHECKSUMS")) \
                or entry.ext in (".sha256", ".sha512", ".whl", ".dmg", ".pkg", ".deb", ".rpm"):
            types.add("release")
        if entry.rel.startswith(".claude/") or "/.claude/" in entry.rel \
                or ".claude-plugin/" in entry.rel or entry.rel.startswith(".cursor/"):
            types.add("agent-config")
        if entry.ext == ".py":
            types.add("python")
        elif entry.ext in (".js", ".mjs", ".cjs", ".ts"):
            types.add("javascript")
    return sorted(types)
