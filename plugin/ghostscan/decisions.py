"""Findings the user has looked at and accepted.

A decision is a note, never a pass: it does not change a verdict, and an install is still questioned.
Decisions live in GhostScan's own data folder. Nothing in a reviewed folder can create or change one.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, fields
from typing import Dict, List, Optional

from . import model as m
from .cache import Store
from .sanitize import clean

KEEP_DAYS = 90
MAX_SAVED = 500
FILE = "decisions.json"


@dataclass
class Decision:
    code: str
    key: str               # which finding, in which project, with which content
    project: str
    title: str
    severity: str
    where: str
    reason: str
    at: str                # ISO date
    until: str

    def expired(self, today: Optional[datetime.date] = None) -> bool:
        return (today or _today()).isoformat() >= self.until


def _today() -> datetime.date:
    return datetime.datetime.now(datetime.timezone.utc).date()


def _hash(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()


def key_of(store: Store, a: m.Assessment, f: m.Finding, files: Optional[Dict[str, str]] = None) -> str:
    """Changes with the finding, its severity, or the content of any file it is in."""
    if files is None:
        files = known_files(store, a)
    places = [f.path] + [re.sub(r":\d+$", "", where) for where in f.locations]
    digests = [files.get(place, "") for place in dict.fromkeys(places)]
    # Without a fingerprint for every place, only the same content as a whole is the same finding.
    whole = "" if all(digests) and f.occurrences <= len(f.locations) + 1 else a.artifact.fingerprint
    return _hash(a.artifact.source or a.artifact.path, a.artifact.place, f.rule, f.title, f.severity,
                 str(f.occurrences), *places, *digests, whole)


def known_files(store: Store, a: m.Assessment) -> Dict[str, str]:
    found = (store.inventory(a.id) or {}).get("files")
    return found if isinstance(found, dict) else {}


def load(store: Store) -> List[Decision]:
    raw = store._read(os.path.join(store.root, FILE))
    names = {f.name for f in fields(Decision)}
    out = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict) and names <= set(item) and all(isinstance(item[n], str) for n in names):
            out.append(Decision(**{n: item[n] for n in names}))
    return out


def _save(store: Store, items: List[Decision]) -> None:
    os.makedirs(store.root, mode=0o700, exist_ok=True)
    store._write(os.path.join(store.root, FILE), json.loads(json.dumps([asdict(d) for d in items[-MAX_SAVED:]])))


def accept(store: Store, a: m.Assessment, number: int, reason: str) -> Decision:
    f = a.findings[number - 1]
    key, today = key_of(store, a, f), _today()
    where = "%s:%d" % (f.path, f.line) if f.path and f.line else f.path
    decision = Decision(_hash(key, today.isoformat())[:6], key, clean(a.artifact.name, 80), clean(f.title, 110), f.severity,
                        clean(where, 160), clean(reason, 200), today.isoformat(),
                        (today + datetime.timedelta(days=KEEP_DAYS)).isoformat())
    _save(store, [d for d in load(store) if d.key != key] + [decision])
    return decision


def restore(store: Store, code: str) -> Optional[Decision]:
    items = load(store)
    found = next((d for d in items if d.code == code), None)
    if found:
        _save(store, [d for d in items if d is not found])
    return found


def clear(store: Store) -> int:
    count = len(load(store))
    if count:
        _save(store, [])
    return count


def matching(store: Store, a: m.Assessment) -> Dict[int, Decision]:
    """{finding number: decision} for decisions that still hold."""
    saved = {d.key: d for d in load(store) if not d.expired()}
    if not saved or not a.findings:
        return {}
    files = known_files(store, a)
    out = {}
    for number, f in enumerate(a.findings, 1):
        decision = saved.get(key_of(store, a, f, files))
        if decision:
            out[number] = decision
    return out
