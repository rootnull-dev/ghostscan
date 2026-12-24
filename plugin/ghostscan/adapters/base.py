"""Shared base for adapters: find a tool, run it with as little trust as possible.

The tool is the user's own, but its input is hostile. So every run gets an empty
working folder (scanners load config from the current folder), a short list of
environment variables (no keys or tokens), no shell, a time limit and an output cap.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import IO, Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from .. import model as m
from ..checks.mcp import in_side_dir
from ..engine import Context, Engine
from ..sanitize import clean

EXTRA_DIRS = ("~/.local/bin", "/opt/homebrew/bin", "/usr/local/bin")
MAX_OUTPUT = 128 * 1024 * 1024
PROBE_TIMEOUT = 20.0

_ENV_ALLOWED = ("HOME", "LANG", "LANGUAGE", "SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
                "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CACHE_HOME")
_ENV_ONLINE = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
               "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")
# Second line of defense: a tool that ignores its offline settings reaches a closed port.
_NOWHERE = "http://127.0.0.1:9"
_OFFLINE = dict({name: _NOWHERE for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                                             "https_proxy", "all_proxy")}, NO_PROXY="", no_proxy="")
_versions: Dict[str, str] = {}      # cache token -> version, for this process


class ToolError(RuntimeError):
    """The tool did not give a usable answer; the runner reports the engine as FAILED."""
    timeout = False


class ToolTimeout(ToolError):
    timeout = True


class ExternalEngine(Engine):
    external = True
    core = False
    executable = ""
    version_args: Tuple[str, ...] = ("--version",)
    version_pattern = r"(\d+\.\d+[\w.+-]*)"
    timeout = 60.0
    why_not = ""        # set by `probe` together with a status other than PENDING

    # -- finding the tool ----------------------------------------------------------
    def locate(self) -> str:
        """Absolute path of the executable, or "". Only looks at the file system."""
        return shutil.which(self.executable, path=os.pathsep.join(_search_path())) or ""

    def cache_token(self) -> str:
        path = self.locate()
        try:
            info = os.stat(path)
        except OSError:
            return ""
        return "%s:%d:%d" % (path, info.st_mtime_ns, info.st_size)

    def applicable(self, ctx: Context) -> bool:
        return not ctx.tree.single_file and super().applicable(ctx)

    def blocked(self, ctx: Context) -> str:
        """Why this tool should not run here, or ""."""
        return ""

    def probe(self, ctx: Context) -> Tuple[str, str]:
        path, self.why_not = self.locate(), ""
        if not path:
            self.why_not = m.ABSENT
            return m.UNAVAILABLE, "not installed (optional)"
        if _inside(path, ctx.tree.root):
            self.why_not = m.REFUSED
            return m.SKIPPED, "the only copy found is inside the project being inspected"
        note = self.blocked(ctx)
        if note:
            self.why_not = m.DISABLED
            return m.SKIPPED, note
        token = self.cache_token()
        if token not in _versions:
            try:
                _, out, err = self.run_tool([path, *self.version_args], ctx, PROBE_TIMEOUT)
                match = re.search(self.version_pattern, out + "\n" + err)
            except (ToolError, OSError):
                match = None
            if not match:
                self.why_not = m.BROKEN
                return m.UNAVAILABLE, "installed, but it did not start"
            _versions[token] = match.group(1)[:30]
        self.version = _versions[token]
        return m.PENDING, ""

    # -- running it ------------------------------------------------------------------
    def uses_network(self, ctx: Context) -> bool:
        return False

    def prepare(self, folder: str) -> Dict[str, str]:
        """Write helper files into a private folder; return extra environment variables."""
        return {}

    def target(self, ctx: Context) -> str:
        """The artifact as an argument no tool can mistake for a flag or a package name."""
        root = ctx.tree.root
        if not os.path.isabs(root) or not os.path.exists(root):
            raise ToolError("the inspected folder is no longer there")
        return root

    def run_tool(self, argv: Sequence[str], ctx: Context, timeout: float) -> Tuple[int, str, str]:
        """(exit code, stdout, stderr). Raises ToolError on timeout or oversized output."""
        if not os.path.isabs(argv[0]) or _inside(argv[0], ctx.tree.root):
            raise ToolError("refusing to run a program supplied by the inspected project")
        limit = min(timeout, ctx.remaining())
        if limit <= 0:
            raise ToolTimeout("the time budget was used up")
        with private_folder() as private:
            cwd, temp, own = (os.path.join(private, name) for name in ("cwd", "tmp", "own"))
            for folder in (cwd, temp, own):
                os.mkdir(folder)
            env = _environment(os.environ, ctx.tree.root, temp, self.uses_network(ctx))
            env.update(self.prepare(own))
            return _execute(list(argv), cwd, env, limit)

    # -- results ------------------------------------------------------------------------
    def keep(self, findings: List[m.Finding], ctx: Context, result: m.EngineResult) -> None:
        """Add findings to the result, applying what only the inventory knows."""
        base = ctx.tree.base
        for f in findings:
            if f.path and not _inside(os.path.join(base, f.path), base):
                continue        # a link out of the project: its target is not the project's content
            if in_side_dir(f.path) or _under(f.path, ctx.tree.skipped_dirs + [".git"]):
                # Tests, samples and installed dependencies are not what the user runs.
                # A known-malware record is a fact, so it keeps its severity but not its weight.
                if f.topic == "known-malware":
                    f.confidence = "low"
                elif f.severity in ("critical", "high", "medium"):
                    f.severity = "low"
            entry = ctx.tree.get(f.path)
            if not f.snippet and f.line and entry:
                f.snippet = "".join(ctx.tree.text(entry).splitlines()[f.line - 1:f.line])
            result.findings.append(f)

    @staticmethod
    def incomplete(result: m.EngineResult, why: str) -> None:
        result.status = m.INCONCLUSIVE
        result.limitations.append(clean(why, 200))


@contextlib.contextmanager
def private_folder() -> Iterator[str]:
    """A folder only this user can read, removed afterwards even if a tool left odd files."""
    path = os.path.realpath(tempfile.mkdtemp(prefix="ghostscan-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# -- helpers for parsers ------------------------------------------------------------------
def load_object(raw: str) -> Dict[str, Any]:
    """The tool's JSON object. Raises ValueError so that junk becomes FAILED, not "clean"."""
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def items(value: Any) -> List[Dict[str, Any]]:
    """The dict members of a list; anything else counts as absent."""
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def table(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def number(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def relative(path: str, root: str) -> str:
    """`path` relative to `root` with "/" separators, or "" when it is not below it."""
    full = os.path.normpath(os.path.join(root, path))
    for candidate, top in ((full, os.path.normpath(root)),
                           (os.path.realpath(full), os.path.realpath(root))):
        if candidate.startswith(top.rstrip(os.sep) + os.sep):
            return os.path.relpath(candidate, top).replace(os.sep, "/")
    return ""


def last_line(stderr: str) -> str:
    lines = [line for line in stderr.splitlines() if line.strip()]
    return clean(lines[-1]) if lines else "no message"


# -- internals ------------------------------------------------------------------------------
def _search_path() -> List[str]:
    """Absolute entries only: "." or "bin" would depend on where we happen to be."""
    listed = os.environ.get("PATH", "").split(os.pathsep) + [os.path.expanduser(d) for d in EXTRA_DIRS]
    return [d for d in dict.fromkeys(listed) if os.path.isabs(d)]


def _inside(path: str, root: str) -> bool:
    """True when `path`, or what it links to, is `root` or below it."""
    top = os.path.realpath(root)
    resolved = os.path.realpath(path)
    return resolved == top or resolved.startswith(top.rstrip(os.sep) + os.sep)


def _under(rel: str, folders: Sequence[str]) -> bool:
    return any(rel == folder or rel.startswith(folder + "/") for folder in folders)


def _environment(source: Mapping[str, str], root: str, temp: str, online: bool) -> Dict[str, str]:
    names = _ENV_ALLOWED + (_ENV_ONLINE if online else ())
    env = {k: v for k, v in source.items() if k in names or k.startswith("LC_")}
    env["PATH"] = os.pathsep.join(d for d in _search_path() if not _inside(d, root))
    env.update(TMPDIR=temp, TEMP=temp, TMP=temp)
    if not online:
        env.update(_OFFLINE)
    return env


def _execute(argv: List[str], cwd: str, env: Dict[str, str], limit: float) -> Tuple[int, str, str]:
    deadline = time.monotonic() + limit
    process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, close_fds=True, start_new_session=os.name == "posix")
    readers = [_Reader(process.stdout), _Reader(process.stderr)]
    try:
        while process.poll() is None:
            if any(r.overflow for r in readers):
                raise ToolError("produced more output than GhostScan accepts")
            if time.monotonic() > deadline:
                raise ToolTimeout("did not finish within %d seconds" % max(1, round(limit)))
            time.sleep(0.02)
    finally:
        _kill_group(process)        # also ends helpers that outlived the tool
        for reader in readers:
            reader.thread.join(5)
    if any(r.overflow for r in readers):
        raise ToolError("produced more output than GhostScan accepts")
    out, err = (b"".join(r.chunks).decode("utf-8", "replace") for r in readers)
    return process.returncode, out, err


class _Reader:
    """Drains a pipe in the background and stops storing at the cap."""

    def __init__(self, pipe: Optional[IO[bytes]]):
        self.chunks: List[bytes] = []
        self.overflow = False
        self._pipe = pipe
        self.thread = threading.Thread(target=self._drain, daemon=True)
        self.thread.start()

    def _drain(self) -> None:
        size = 0
        assert self._pipe is not None
        with self._pipe as pipe:
            for chunk in iter(lambda: pipe.read1(65536), b""):      # type: ignore[attr-defined]
                size += len(chunk)
                if size > MAX_OUTPUT:
                    self.overflow = True
                    return
                self.chunks.append(chunk)


def _kill_group(process: "subprocess.Popen[bytes]") -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except OSError:
        pass        # everything has already exited
    process.wait()
