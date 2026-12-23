"""AI model files that can run code when opened.

Pickle files are small programs. This reads their instructions with pickletools and
never loads them: a tiny stack machine works out which functions they would call.
"""
from __future__ import annotations

import bz2
import io
import lzma
import pickletools
import re
import zipfile
import zlib
from typing import BinaryIO, Dict, List, NamedTuple, Optional, Set, Tuple

from .. import model as m
from ..engine import Context, Engine
from ..walk import Entry

MAX_BYTES = 200_000_000         # most that is held in memory for one file
MAX_MEMBERS = 5_000
MAX_OPS = 4_000_000

_PICKLE_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".dill", ".npy", ".npz"}
_KERAS_EXTS = {".keras", ".h5", ".hdf5"}
_DATA_ONLY_EXTS = {".safetensors", ".gguf", ".onnx", ".tflite"}
_MAYBE_EXTS = {".bin", ".model", ".weights", ".data", ".dat", ".p", ".sav", ".pck"}      # judged by their first bytes
_PACKED = re.compile(r"\.(?:pkl|pickle|pt|pth|joblib)\.(?:gz|bz2|xz|z|lzma|tar)$", re.I)
_OBJECT_ARRAY = re.compile(rb"[\"'][|<>=]?O[\"'48]")
_PICKLE_START = re.compile(rb"^\x80[\x02-\x05]")
_TEST_FILE = re.compile(r"(^|/)(tests?|testing|__tests__|fixtures?|testdata)/", re.I)
_LOOKS_PICKLED = re.compile(rb"^(?:\x80[\x02-\x05]|PK\x03\x04|\(?[ci](?:os|nt|posix|sys|subprocess|builtins|__builtin__)\n)")

# What a pickle may name. Anything that can start programs or load more code is "runs".
_RUNS_MODULES = {"os", "posix", "nt", "subprocess", "runpy", "pty", "commands", "popen2", "code", "codeop", "pdb", "bdb",
                 "timeit", "cProfile", "profile", "trace", "doctest", "pydoc", "_posixsubprocess", "multiprocessing", "asyncio",
                 "pip", "ensurepip", "venv", "idlelib", "distutils", "setuptools", "test"}
_RUNS_BUILTINS = {"eval", "exec", "compile", "__import__", "execfile", "breakpoint", "input"}
_REACHES_MODULES = {"sys", "shutil", "socket", "webbrowser", "importlib", "imp", "pkgutil", "zipimport", "ctypes", "_ctypes",
                    "signal", "marshal", "pickle", "_pickle", "cPickle", "urllib", "urllib2", "http", "ftplib", "smtplib",
                    "requests", "httpx", "aiohttp", "tempfile", "glob", "io", "_io", "types", "gc", "inspect", "threading",
                    "linecache", "logging", "mmap", "ssl", "telnetlib", "xmlrpc", "sqlite3", "tarfile", "zipfile"}
_REACHES_BUILTINS = {"getattr", "setattr", "delattr", "open", "globals", "locals", "vars", "apply", "file"}
_SAFE_BUILTINS = {"set", "frozenset", "list", "dict", "tuple", "slice", "object", "complex", "bytearray", "bytes", "int",
                  "float", "bool", "str", "range", "xrange", "long", "unicode", "type", "reversed", "enumerate", "zip", "map",
                  "print", "len", "sum", "min", "max", "sorted", "abs", "round", "super", "property", "staticmethod",
                  "classmethod", "NotImplemented", "Ellipsis", "basestring", "filter", "repr", "hash", "iter", "next", "id"}
_SAFE_ROOTS = {"torch", "torchvision", "torchaudio", "__torch__", "numpy", "collections", "_codecs", "sklearn", "scipy", "pandas",
               "copyreg", "copy_reg", "datetime", "decimal", "_decimal", "fractions", "uuid", "pathlib", "argparse", "re", "enum",
               "typing", "array", "_operator", "itertools", "transformers", "tokenizers", "xgboost", "lightgbm", "catboost",
               "joblib", "jax", "jaxlib", "flax", "ml_dtypes", "omegaconf", "pytorch_lightning", "lightning", "lightning_fabric",
               "networkx", "PIL", "spacy", "nltk", "gensim", "ultralytics", "random", "_random", "tensorflow", "keras",
               "statsmodels", "imblearn", "category_encoders", "dataclasses", "pyarrow", "polars", "zoneinfo", "dateutil", "pytz"}
_UNSAFE_IN_SAFE = re.compile(
    r"^(?:torch\.(?:hub|load$|serialization\.load|utils\.(?:bottleneck|collect_env|cpp_extension)|_inductor|distributed|testing|"
    r"package|jit\.(?:load|unsupported_tensor_ops)|fx\.experimental)|numpy\.(?:f2py|testing|distutils|load$|lib\.npyio\.load)|"
    r"joblib\.(?:load$|numpy_pickle\.load|externals)|pandas\.(?:read_pickle$|eval$|io\.|core\.computation)|"
    r"re\.Scanner|random\._os|_operator\.(?:methodcaller|attrgetter)|sklearn\.utils\._testing|keras\..*lambda|"
    r"transformers\.(?:pipeline|dynamic_module_utils|utils\.hub)|copyreg\.add_extension|"
    r"(?:torch|numpy|pandas|sklearn|scipy|pathlib|random|uuid|collections|datetime)(?:\.\w+)*\.(?:_?os|_?sys|subprocess|builtins|"
    r"importlib|shutil|socket)(?:\.|$))")


class Globals(NamedTuple):
    names: Set[str]              # "module.name"
    called: bool                 # something is called, not only mentioned
    hidden: bool                 # a name was built in a way GhostScan could not follow
    problem: str                 # why reading stopped early, or ""


def rank(name: str) -> str:
    """'runs', 'reaches', 'unknown' or 'safe' for a name such as os.system."""
    module, _, attribute = name.rpartition(".")
    root = module.split(".")[0]
    if root in ("builtins", "__builtin__", "__builtins__"):
        first = name.split(".")[1] if name.count(".") else ""
        if first in _RUNS_BUILTINS:
            return "runs"
        return "safe" if first in _SAFE_BUILTINS and name.count(".") == 1 else "reaches"
    if root in ("operator", "functools"):
        return "reaches" if attribute in ("methodcaller", "attrgetter", "partial", "reduce") else "safe"
    if root in _RUNS_MODULES:
        return "runs"
    if name == "types.SimpleNamespace" or name == "io.BytesIO" or name == "_io.BytesIO" or root == "posixpath":
        return "safe"
    if root in _REACHES_MODULES:
        return "reaches"
    if root in ("dill", "_dill", "cloudpickle"):
        return "unknown"
    if root in _SAFE_ROOTS:
        return "reaches" if _UNSAFE_IN_SAFE.match(name) else "safe"
    return "unknown"


# -- reading pickles without loading them ----------------------------------------------------------
_MARK = object()
_CALLS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}
_STRINGS = {"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"}
_GETS = {"GET", "BINGET", "LONG_BINGET"}
_PUTS = {"PUT", "BINPUT", "LONG_BINPUT"}


def _effect(op) -> Tuple[bool, int, int]:
    """(clears back to the last mark, values taken besides, values given)."""
    before = op.stack_before
    marked = pickletools.markobject in before
    return marked, before.index(pickletools.markobject) if marked else len(before), len(op.stack_after)


_EFFECTS = {op.name: _effect(op) for op in pickletools.opcodes}


def read_pickle(stream, expired) -> Globals:
    """Names one pickle would import, by following its strings through stack and memo."""
    names: Set[str] = set()
    called = hidden = False
    stack: List[object] = []
    memo: Dict[int, object] = {}
    count = 0
    try:
        for op, arg, _ in pickletools.genops(stream):
            count += 1
            if count % 20_000 == 0 and (count > MAX_OPS or expired()):
                return Globals(names, called, hidden, "too long to read completely")
            kind = op.name
            if kind in _STRINGS:
                stack.append(arg if isinstance(arg, str) else arg.decode("latin-1"))
                continue
            if kind in _GETS:
                stack.append(memo.get(int(arg)))
                continue
            if kind in _PUTS or kind == "MEMOIZE":
                memo[len(memo) if kind == "MEMOIZE" else int(arg)] = stack[-1] if stack else None
                continue
            if kind == "MARK":
                stack.append(_MARK)
                continue
            if kind == "DUP":
                stack.append(stack[-1] if stack else None)
                continue
            if kind in ("GLOBAL", "INST"):
                names.add(str(arg).replace(" ", ".", 1))
            elif kind == "STACK_GLOBAL":
                pair = stack[-2:]
                if len(pair) == 2 and all(isinstance(p, str) for p in pair):
                    names.add("%s.%s" % (pair[0], pair[1]))
                else:
                    hidden = True
            elif kind.startswith("EXT"):
                hidden = True
            called = called or kind in _CALLS
            marked, take, gives = _EFFECTS[kind]
            if marked:
                while stack and stack.pop() is not _MARK:
                    pass
            if take:
                del stack[-take:]
            if gives:
                stack.append(None)
                if gives > 1:
                    stack.extend([None] * (gives - 1))
    except Exception as error:                       # hostile input can fail in many ways
        if count == 0:
            return Globals(names, called, hidden, "not a pickle")
        return Globals(names, called, hidden, "damaged or mixed with other data (%s)" % type(error).__name__)
    return Globals(names, called, hidden, "")


_WATCHED = "|".join(sorted(_RUNS_MODULES | _REACHES_MODULES | {"builtins", "__builtin__", "torch", "numpy", "joblib", "pandas"},
                           key=len, reverse=True)).encode()
_RAW_GLOBAL = re.compile(rb"[ci]((?:" + _WATCHED + rb")(?:\.[\w.]{1,60})?)\n([\w.]{1,60})\n")
_RAW_STACK_GLOBAL = re.compile(rb"\x8c[\x02-\x3c]((?:" + _WATCHED + rb")(?:\.[\w.]{1,60})?)(?:\x94|q.|r....)?"
                               rb"\x8c[\x01-\x3c]([\w.]{1,60})(?:\x94|q.|r....)?\x93", re.S)


def search_names(data: bytes) -> Set[str]:
    """Fallback for bytes that stop being a clean pickle, such as arrays saved by joblib."""
    found = set()
    for pattern in (_RAW_GLOBAL, _RAW_STACK_GLOBAL):
        for f in pattern.finditer(data):
            name = "%s.%s" % (f.group(1).decode("latin-1"), f.group(2).decode("latin-1"))
            if rank(name) in ("runs", "reaches"):
                found.add(name)
    return found


# -- the check ----------------------------------------------------------------------------------------
class _File:
    """What was learned about one file."""

    def __init__(self) -> None:
        self.names: Set[str] = set()
        self.called = False
        self.hidden = False
        self.problems: List[str] = []

    def take(self, found: Globals) -> None:
        self.names |= found.names
        self.called = self.called or found.called
        self.hidden = self.hidden or found.hidden


class ModelFileCheck(Engine):
    id = "ghost.models"
    name = "AI model files"
    capability = "Code hidden in model files"
    limitations = (
        "Finds code that runs when a model file is opened. It does not judge what the model itself answers.",)

    def applicable(self, ctx: Context) -> bool:
        return any(_candidate(entry) for entry in ctx.tree.files)

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        data_only = 0
        for entry in ctx.tree.files:
            kind = _candidate(entry)
            if not kind:
                continue
            head = _head(entry)
            if kind == "maybe" and not _LOOKS_PICKLED.match(head):
                continue
            if kind == "data" and not _PICKLE_START.match(head):
                data_only += 1
                continue
            result.files_applicable += 1
            if ctx.expired():
                result.status = m.INCONCLUSIVE
                result.note = "stopped early: time budget used up"
                return
            try:
                with open(entry.path, "rb") as handle:
                    self._file(entry, kind, handle, ctx, result)
                result.files_examined += 1
            except OSError:
                result.status = m.INCONCLUSIVE
                result.limitations.append("A model file could not be opened.")
        if data_only:
            result.note = "%d model file%s in a format that cannot run code" % (data_only, "" if data_only == 1 else "s")
        elif not result.files_applicable:
            result.note = "no model files that can run code"

    def _file(self, entry: Entry, kind: str, handle: BinaryIO, ctx: Context, result: m.EngineResult) -> None:
        # Tree.data stops at 1 MB, which would let a pickle hide its last instructions.
        if kind == "keras":
            packed = handle.read(2) == b"PK"
            handle.seek(0)
            self._keras(entry, _member(handle, "config.json") if packed else handle.read(MAX_BYTES), result)
            if not packed:
                return
        found = _File()
        _inspect(handle, entry.size, found, ctx)
        self._report(entry, found, result)

    @staticmethod
    def _keras(entry: Entry, data: bytes, result: m.EngineResult) -> None:
        if re.search(rb"\"class_name\"\s{0,3}:\s{0,3}\"Lambda\"", data):
            result.findings.append(_finding(
                "GS-MODEL-004", "A model contains custom code", "low", "medium", entry,
                "This Keras model has a Lambda layer, which stores a small program inside the model.",
                "Older Keras versions run it as soon as the model is loaded.",
                "Load it only if you trust the author, and keep Keras safe mode on.", "What the code does was not checked."))

    @staticmethod
    def _report(entry: Entry, found: _File, result: m.EngineResult) -> None:
        groups: Dict[str, List[str]] = {"runs": [], "reaches": [], "unknown": [], "safe": []}
        for name in sorted(found.names):
            groups[rank(name)].append(name)
        listed = ", ".join((groups["runs"] or groups["reaches"] or groups["unknown"])[:6])
        action = "Do not open this file. Ask for a version in the safetensors format, which cannot run code."
        if groups["runs"]:
            result.findings.append(_finding(
                "GS-MODEL-001", "A model file runs programs when opened", "critical" if found.called else "high", "high", entry,
                "The file tells Python to use functions that start programs or run code.",
                "Opening the model would run them on your computer. A real model does not need this.", action, "", listed))
        elif groups["reaches"]:
            only_getattr = all(n.endswith((".getattr", ".partial", ".reduce", ".attrgetter")) for n in groups["reaches"])
            result.findings.append(_finding(
                "GS-MODEL-002", "A model file can reach outside the model", "high", "low" if only_getattr else "medium", entry,
                "The file tells Python to use functions for files, the network or loading more code.",
                "A real model rarely needs these, and they can be combined into an attack.", action,
                "A few older tools save harmless files this way.", listed))
        elif found.hidden:
            result.findings.append(_finding(
                "GS-MODEL-003", "A model file hides which code it uses", "medium", "medium", entry,
                "The file builds the name of a function in a way that could not be followed.",
                "Normal tools write these names out plainly.", action, "The hidden name is unknown."))
        elif groups["unknown"]:
            result.findings.append(_finding(
                "GS-MODEL-005", "A model file needs code GhostScan does not know", "medium", "low", entry,
                "Opening the file uses code from packages outside the common machine-learning tools.",
                "It is often the author's own code. It runs when the file is opened.",
                "Check that these names belong to the project, or ask for a safetensors version.",
                "GhostScan did not check what that code does.", listed))
        if found.problems and _TEST_FILE.search(entry.rel):       # broken on purpose: say so, but do not doubt the rest
            result.findings.append(_finding(
                "GS-MODEL-006", "A test file could not be read as a model", "low", "low", entry,
                "A model file among the project's tests is damaged or in an unknown format.",
                "Tests often contain broken files on purpose.", "No action needed unless you plan to open this file.",
                "GhostScan could not check the unreadable part."))
            return
        for problem in dict.fromkeys(found.problems):
            text = "A model file was not fully read: %s." % problem
            if text not in result.limitations:
                result.limitations.append(text)
            result.status = m.INCONCLUSIVE


def _finding(rule: str, title: str, severity: str, confidence: str, entry: Entry, observed: str, why: str, action: str,
             uncertainty: str, names: str = "") -> m.Finding:
    return m.Finding(rule, title, severity, confidence, "behavior", observed, why, action, uncertainty,
                     "unsafe-deserialization", entry.rel, 0, names)


def _candidate(entry: Entry) -> str:
    if entry.ext in _PICKLE_EXTS or _PACKED.search(entry.name):
        return "maybe" if entry.ext == ".pth" and entry.size and not entry.binary else "pickle"
    if entry.ext in _KERAS_EXTS:
        return "keras"
    if entry.ext in _DATA_ONLY_EXTS:
        return "data"
    return "maybe" if entry.ext in _MAYBE_EXTS or (entry.binary and not entry.magic and not entry.ext) else ""


def _head(entry: Entry) -> bytes:
    try:
        with open(entry.path, "rb") as handle:
            return handle.read(16)
    except OSError:
        return b""


def _member(handle: BinaryIO, name: str) -> bytes:
    try:
        with zipfile.ZipFile(handle) as archive, archive.open(name) as part:
            return part.read(5_000_000)
    except Exception:
        return b""


class _Bounded:
    """A stream that refuses to hand out more than MAX_BYTES at once: sizes in a pickle can lie."""

    def __init__(self, stream: BinaryIO):
        self._stream = stream
        self.tell = stream.tell

    def read(self, size: int) -> bytes:
        if size > MAX_BYTES:
            raise ValueError("part too large")
        return self._stream.read(size)

    def readline(self) -> bytes:
        return self._stream.readline(1_000_000)


def _unpack(data: bytes) -> Tuple[Optional[bytes], str]:
    """Undo whole-file compression, as joblib and pickle users apply it. (None if not compressed, problem)."""
    try:
        if data[:2] == b"\x1f\x8b":
            engine = zlib.decompressobj(31)
        elif data[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
            engine = zlib.decompressobj()
        elif data[:3] == b"BZh":
            engine = bz2.BZ2Decompressor()
        elif data[:6] == b"\xfd7zXZ\x00" or data[:3] == b"]\x00\x00":
            engine = lzma.LZMADecompressor()
        else:
            return None, ""
        out = engine.decompress(data, MAX_BYTES)
        return out, "" if len(out) < MAX_BYTES else "it unpacks to more than 200 MB"
    except (zlib.error, OSError, lzma.LZMAError, EOFError, ValueError):
        return b"", "its compression could not be read"


def _inspect(handle: BinaryIO, size: int, found: _File, ctx: Context) -> None:
    head = handle.read(16)
    handle.seek(0)
    if head[:1] in (b"\x1f", b"\x78", b"B", b"\xfd", b"]"):
        data, problem = _unpack(handle.read(MAX_BYTES))
        if problem:
            found.problems.append(problem)
        if data is not None:
            handle, size, head = io.BytesIO(data), len(data), data[:16]
        handle.seek(0)
    if not size:
        return
    if head.startswith(b"\x93NUMPY"):
        _npy(handle, size, found, ctx)
        return
    zipped = head.startswith(b"PK")
    if zipped or zipfile.is_zipfile(handle):
        _zip(handle, found, ctx)
    if not zipped:                             # also a pickle with a zip glued to its end
        handle.seek(0)
        _pickles(handle, size, found, ctx)


def _npy(handle: BinaryIO, size: int, found: _File, ctx: Context) -> None:
    """Arrays are plain numbers unless the header says they hold Python objects."""
    lead = handle.read(12)
    wide = lead[6:7] != b"\x01"
    length = int.from_bytes(lead[8:12] if wide else lead[8:10], "little")
    start = 12 if wide else 10
    handle.seek(start)
    header = handle.read(min(length, 1_000_000))
    if _OBJECT_ARRAY.search(header):
        handle.seek(start + length)
        _pickles(handle, size, found, ctx)


def _zip(handle: BinaryIO, found: _File, ctx: Context) -> None:
    budget = MAX_BYTES
    try:
        with zipfile.ZipFile(handle) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS:
                found.problems.append("it holds too many parts")
            for info in members[:MAX_MEMBERS]:
                if info.is_dir() or not info.file_size:
                    continue
                if ctx.expired():
                    found.problems.append("time ran out")
                    return
                body = _pickle_member(archive, info, budget, found)
                if not body:
                    continue
                budget -= len(body)
                if body.startswith(b"\x93NUMPY"):
                    _npy(io.BytesIO(body), len(body), found, ctx)
                else:
                    _pickles(io.BytesIO(body), len(body), found, ctx)
                if budget <= 0:
                    found.problems.append("it unpacks to more than 200 MB")
                    return
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError, RuntimeError):
        found.problems.append("its container is damaged")
        handle.seek(0)
        found.names |= search_names(handle.read(MAX_BYTES))


def _pickle_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, budget: int, found: _File) -> bytes:
    name = info.filename.lower()
    try:
        with archive.open(info) as part:
            head = part.read(200)
            if head.startswith(b"\x93NUMPY"):          # number-only arrays can be huge and are harmless
                return head + part.read(budget) if _OBJECT_ARRAY.search(head) else b""
            if name.endswith((".pkl", ".pickle", ".pt", ".pth", ".joblib")) or _PICKLE_START.match(head):
                return head + part.read(budget)
    except Exception:                                   # PyTorch opens some archives that zipfile rejects
        if name.endswith((".pkl", ".pickle", ".npy")):
            found.problems.append("a part of it is damaged or locked")
    return b""


def _pickles(handle: BinaryIO, size: int, found: _File, ctx: Context) -> None:
    """One pickle, or several in a row followed by raw numbers as older PyTorch files have."""
    for index in range(1000):
        start = handle.tell()
        if start >= size:
            return
        marked = bool(_PICKLE_START.match(handle.read(2)))
        handle.seek(start)
        if index >= 5 and not marked:
            return
        part = read_pickle(_Bounded(handle), ctx.expired)
        if index and part.problem and not marked:
            return                                         # the raw numbers after the last pickle
        found.take(part)
        if part.problem:
            handle.seek(start)
            raw = search_names(handle.read(MAX_BYTES))
            found.names |= raw
            found.called = found.called or bool(raw)
            # joblib writes arrays into the middle of the pickle; the search above covered the rest.
            joblib = any(name.startswith("joblib.numpy_pickle.") for name in part.names)
            if not joblib or part.problem.startswith("too long") or size - start > MAX_BYTES:
                found.problems.append(part.problem)
            return
