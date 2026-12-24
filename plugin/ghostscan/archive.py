"""Unpacks an archive into a private folder so that it can be read. Nothing in it is run.

Used only when the user asks to review an archive. Everything about the archive is hostile: names,
sizes, links and duplicates. Whatever is refused is reported, and then the review cannot end in a clean verdict.
"""
from __future__ import annotations

import bz2
import contextlib
import gzip
import lzma
import os
import re
import tarfile
import zipfile
import zlib
from typing import IO, Any, Iterator, List, NamedTuple, Set

SUPPORTED = re.compile(r"\.(?:zip|skill|mcpb|dxt|vsix|whl|tar|tgz|tar\.gz|tar\.bz2|tar\.xz)$", re.I)
MAX_ARCHIVE = 500_000_000       # bytes of the packed file
MAX_ENTRIES = 20_000
MAX_UNPACKED = 500_000_000      # bytes written, counted while unpacking, whatever the archive claims
_ZIP = re.compile(r"\.(?:zip|skill|mcpb|dxt|vsix|whl)$", re.I)


class ArchiveError(ValueError):
    """The archive as a whole cannot be reviewed. The message is GhostScan's own words."""


class Unpacked(NamedTuple):
    folder: str
    refused: List[str]          # names of entries that were not unpacked
    cut: bool                   # a limit was reached


@contextlib.contextmanager
def unpacked(path: str) -> Iterator[Unpacked]:
    from .adapters.base import private_folder
    if os.path.getsize(path) > MAX_ARCHIVE:
        raise ArchiveError("the archive is larger than %d MB" % (MAX_ARCHIVE // 1_000_000))
    with private_folder() as work:
        folder = os.path.join(work, "content")
        os.mkdir(folder, 0o700)
        writer = _Writer(folder)
        try:
            (_zip if _ZIP.search(path) else _tar)(path, writer)
        except _Full:
            writer.cut = True
        except (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError, OSError, ValueError, RuntimeError,
                NotImplementedError, KeyError, OverflowError) as error:
            if isinstance(error, ArchiveError):
                raise
            if not writer.count:
                raise ArchiveError("the archive is damaged or uses a format GhostScan does not read") from None
            writer.cut = True       # what came out is still worth reading
        yield Unpacked(folder, writer.refused, writer.cut)


class _Full(Exception):
    pass


class _Writer:
    def __init__(self, folder: str):
        self.folder = folder
        self.refused: List[str] = []
        self.cut = False
        self.count = self.bytes = 0
        self._seen: Set[str] = set()

    def refuse(self, name: str) -> None:
        if len(self.refused) < 200:
            self.refused.append(name[:300] or "an entry without a name")
        else:
            self.cut = True

    def add(self, name: str, source: IO[bytes], executable: bool) -> None:
        self.count += 1
        if self.count > MAX_ENTRIES:
            raise _Full
        parts = _parts(name)
        # Two entries with one name: which of them is used depends on the program that unpacks it.
        key = "/".join(parts).casefold()
        if not parts or key in self._seen:
            self.refuse(name)
            return
        self._seen.add(key)
        path = os.path.join(self.folder, *parts)
        try:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                             0o700 if executable else 0o600)
        except (OSError, ValueError):
            self.refuse(name)
            return
        with os.fdopen(handle, "wb") as out:
            for chunk in iter(lambda: source.read(1 << 16), b""):
                self.bytes += len(chunk)
                if self.bytes > MAX_UNPACKED:
                    raise _Full
                out.write(chunk)


def _parts(name: str) -> List[str]:
    """The path inside the folder, or [] when the name points elsewhere or means different things on different systems."""
    if not name or len(name) > 1000 or name.startswith("/") or "\\" in name or ":" in name or "\0" in name:
        return []
    parts = [p for p in name.split("/") if p not in ("", ".")]
    return [] if any(p == ".." or p != p.rstrip(" .") for p in parts) else parts


def _zip(path: str, writer: _Writer) -> None:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            mode = info.external_attr >> 16
            if info.flag_bits & 1:
                raise ArchiveError("the archive is protected with a password")
            if mode & 0o170000 not in (0, 0o100000):        # a link or a device
                writer.refuse(info.filename)
                continue
            with archive.open(info) as source:
                writer.add(info.filename, source, bool(mode & 0o111))


class _Limited:
    """Caps what a decompressor may produce, also for headers that tarfile reads on its own."""

    def __init__(self, source: Any):
        self._source, self._left = source, MAX_UNPACKED + MAX_ENTRIES * 1024

    def read(self, size: int = -1) -> bytes:
        if size < 0 or size > self._left:
            raise _Full
        data = self._source.read(size)
        self._left -= len(data)
        return data


def _tar(path: str, writer: _Writer) -> None:
    low = path.lower()
    opener: Any = gzip.open if low.endswith(("gz", "tgz")) else bz2.open if low.endswith("bz2") else \
        lzma.open if low.endswith("xz") else open
    with opener(path, "rb") as raw, tarfile.open(fileobj=_Limited(raw), mode="r|") as archive:   # type: ignore[arg-type]
        for member in archive:
            if member.isdir():
                continue
            source = archive.extractfile(member) if member.isreg() else None
            if source is None:
                writer.refuse(member.name)
                continue
            writer.add(member.name, source, bool(member.mode & 0o111))


def apply(tree, content: Unpacked) -> None:
    """Makes sure that anything left out is counted as not read."""
    tree.unreadable += content.refused
    if content.cut:
        tree.truncated = True
    if content.refused or content.cut:
        tree.cacheable = False


__all__ = ["ArchiveError", "SUPPORTED", "apply", "unpacked"]
