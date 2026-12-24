"""Local storage: past reports, the cache index and per-session notes.

Reports are already sanitized when they arrive here. A cached report saves work;
it is never treated as permission to install something.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional

from . import __version__, model as m

KEEP_REPORTS = 150
WEEK = 7 * 86400
DAY = 86400


def data_dir(explicit: str = "") -> str:
    # An unsubstituted ${...} placeholder is not a path.
    if explicit and not explicit.startswith("${"):
        return os.path.expanduser(explicit)
    return os.environ.get("CLAUDE_PLUGIN_DATA") or os.path.expanduser("~/.ghostscan")


class Store:
    def __init__(self, root: str):
        self.root = root

    def _dir(self, name: str) -> str:
        path = os.path.join(self.root, name)
        os.makedirs(path, mode=0o700, exist_ok=True)
        return path

    def _write(self, path: str, value: Any) -> None:
        handle, temp = tempfile.mkstemp(dir=os.path.dirname(path))   # created 0600
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                json.dump(value, out)
            os.replace(temp, path)
        except BaseException:
            if os.path.exists(temp):
                os.unlink(temp)
            raise

    @staticmethod
    def _read(path: str) -> Any:
        try:
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return None

    # -- reports and history -------------------------------------------------
    def save(self, a: m.Assessment, key: str = "", inventory: Optional[Dict[str, Any]] = None) -> None:
        folder = self._dir("reports")
        stamp = "%s%03d" % (re.sub(r"\D", "", a.started_at), time.time() * 1000 % 1000)
        name = "%s-%s.json" % (stamp, a.id)
        self._write(os.path.join(folder, name), a.to_dict())
        self.latest(a.id)
        if inventory is not None:
            self._save_inventory(a, stamp, inventory)
        if key:
            self._write(os.path.join(self._dir("cache"), key + ".json"),
                        {"report": name, "saved": time.time()})
        for old in self._names()[KEEP_REPORTS:]:
            os.unlink(os.path.join(folder, old))

    def _save_inventory(self, a: m.Assessment, stamp: str, value: Dict[str, Any]) -> None:
        """Names and fingerprints for comparing. Only the last three per folder are of use."""
        folder = self._dir("inventory")
        owner = hashlib.sha256(a.artifact.path.encode("utf-8", "replace")).hexdigest()[:12]
        self._write(os.path.join(folder, "%s-%s-%s.json" % (owner, stamp, a.id)), value)
        names = sorted(os.listdir(folder), reverse=True)
        extra = [n for n in names if n.startswith(owner + "-")][3:]
        by_age = sorted(names, key=lambda n: n.split("-")[1:2], reverse=True)
        for name in set(extra + by_age[KEEP_REPORTS:]):
            os.unlink(os.path.join(folder, name))

    def inventory(self, report_id: str) -> Optional[Dict[str, Any]]:
        folder = os.path.join(self.root, "inventory")
        try:
            name = next((n for n in os.listdir(folder) if n.endswith("-%s.json" % report_id)), "")
        except OSError:
            return None
        value = self._read(os.path.join(folder, name)) if name else None
        return value if isinstance(value, dict) else None

    def latest(self, report_id: str) -> None:
        """Remember which review was shown last; a cached one is not the newest file."""
        self._write(os.path.join(self._dir("cache"), "latest.json"), {"id": report_id})

    def mark(self, a: m.Assessment, taken: str) -> None:
        """Record what was done about a review that is already saved."""
        a.taken = taken
        name = next((n for n in self._names() if n.endswith("-%s.json" % a.id)), "")
        saved = self._load(name) if name else None
        if saved and saved.taken != taken:
            saved.taken = taken
            self._write(os.path.join(self.root, "reports", name), saved.to_dict())

    def _names(self) -> List[str]:
        try:
            names = os.listdir(os.path.join(self.root, "reports"))
        except OSError:
            return []
        return sorted((n for n in names if n.endswith(".json")), reverse=True)

    def _load(self, name: str) -> Optional[m.Assessment]:
        raw = self._read(os.path.join(self.root, "reports", name))
        try:
            return m.Assessment.from_dict(raw) if raw else None
        except (KeyError, TypeError):
            return None

    def history(self, limit: int = 20) -> List[m.Assessment]:
        return [a for a in (self._load(n) for n in self._names()[:limit]) if a]

    def find(self, query: str = "") -> Optional[m.Assessment]:
        """Newest report, or the newest whose id, name or path matches."""
        if not query:
            last = self._read(os.path.join(self.root, "cache", "latest.json"))
            wanted = str(last.get("id", "")) if isinstance(last, dict) else ""
            name = next((n for n in self._names() if wanted and n.endswith("-%s.json" % wanted)), "")
            found = self._load(name) if name else None
            if found:
                return found
        for a in self.history(KEEP_REPORTS):
            if not query or a.id.startswith(query) or a.artifact.name == query \
                    or a.artifact.path.rstrip("/").endswith(query.rstrip("/")):
                return a
        return None

    # -- cache -----------------------------------------------------------------
    def lookup(self, key: str) -> Optional[m.Assessment]:
        index = self._read(os.path.join(self.root, "cache", key + ".json"))
        if not isinstance(index, dict):
            return None
        a = self._load(os.path.basename(str(index.get("report", ""))))
        if a is None:
            return None
        # Advisory data ages quickly; built-in rules only change with a version.
        fresh = DAY if any(e.external and e.status == m.COMPLETED for e in a.engines) else WEEK
        if not 0 <= time.time() - float(index.get("saved", 0)) <= fresh:
            return None
        a.cached = True
        return a

    # -- which hook events Claude Code really sent, for the health check ---------
    def state(self) -> Dict[str, Any]:
        value = self._read(os.path.join(self.root, "state.json"))
        return value if isinstance(value, dict) else {}

    def record(self, event: str) -> None:
        state = self.state()
        state[event] = {"at": time.strftime("%Y-%m-%dT%H:%M", time.gmtime()), "version": __version__}
        try:
            os.makedirs(self.root, mode=0o700, exist_ok=True)
            self._write(os.path.join(self.root, "state.json"), state)
        except OSError:
            pass                 # only the health check is affected

    def writable(self) -> bool:
        try:
            os.makedirs(self.root, mode=0o700, exist_ok=True)
            with tempfile.TemporaryFile(dir=self.root):
                return True
        except OSError:
            return False

    def clear(self) -> int:
        count = len(self._names())
        for folder in ("reports", "cache", "sessions", "inventory"):
            path = os.path.join(self.root, folder)
            for name in os.listdir(path) if os.path.isdir(path) else []:
                os.unlink(os.path.join(path, name))
        return count

    # -- per-session notes: what was already shown, what the user approved -------
    def session(self, session_id: str) -> Dict[str, Any]:
        raw = self._read(self._session_path(session_id))
        note = raw if isinstance(raw, dict) else {}
        out: Dict[str, Any] = {"seen": [], "ok": [], "asked": {}, "clones": {}}
        for name, empty in out.items():
            if isinstance(note.get(name), type(empty)):
                out[name] = note[name]
        return out

    def save_session(self, session_id: str, note: Dict[str, Any]) -> None:
        folder = self._dir("sessions")
        self._write(self._session_path(session_id), note)
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if time.time() - os.path.getmtime(path) > 2 * DAY:
                os.unlink(path)

    def _session_path(self, session_id: str) -> str:
        name = hashlib.sha256(session_id.encode("utf-8", "replace")).hexdigest()[:24]
        return os.path.join(self.root, "sessions", name + ".json")


def cache_key(fingerprint: str, engines: Iterable, options) -> str:
    parts = [fingerprint, __version__, m.POLICY_VERSION, m.SCHEMA_VERSION,
             str(options.online), str(options.external)]
    parts += sorted("%s=%s" % (e.id, e.cache_token()) for e in engines)
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def cacheable(a: m.Assessment) -> bool:
    return a.verdict != m.INCONCLUSIVE and not any(
        e.status in (m.FAILED, m.INCONCLUSIVE) for e in a.engines)
