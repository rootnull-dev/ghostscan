"""Everything read from an inspected artifact is hostile until it passes here.

Three separate threats: secrets leaking into reports, escape sequences that
rewrite the user's terminal, and text written to steer an AI assistant.
"""
from __future__ import annotations

import os
import re
import unicodedata

_SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:sk|rk|pk|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"(?i)discord(?:app)?\.com/api/webhooks/\S+"),
    re.compile(r"(?i)hooks\.slack\.com/services/\S+"),
]
_ASSIGNED = re.compile(
    r"(?i)([\w-]{0,40}(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization)"
    r"[\w-]{0,40}[\"']?\s{0,5}[:=]\s{0,5}(?:(?:bearer|basic|token|digest)\s{1,5})?)([\"']?)([^\s\"',;)}{$]{6,})")
_USERPASS = re.compile(r"(?i)((?:^|\s)(?:-u|--user|--proxy-user)[ =]{0,3}[\"']?)[^\s:\"']{1,100}:[^\s\"']{1,200}")
_URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,20}://)[^\s/@:]{1,300}(?::[^\s/@]{0,300})?@")
_HOME = os.path.expanduser("~")


def redact(text: str) -> str:
    for pattern in _SECRETS:
        text = pattern.sub("[redacted]", text)
    text = _URL_CREDS.sub(r"\1[redacted]@", text)
    text = _USERPASS.sub(r"\1[redacted]", text)
    text = _ASSIGNED.sub(r"\1\2[redacted]", text)
    if len(_HOME) > 1:
        text = text.replace(_HOME, "~")
    return text


def visible(text: str) -> str:
    """Make control, bidi, zero-width and tag characters visible and inert."""
    out = []
    for ch in text:
        if ch in "\t\n\r":
            out.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cs", "Zl", "Zp"):
            out.append("<U+%04X>" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def clean(text: str, limit: int = 160) -> str:
    """For evidence shown to the user. Redacts before the final cut, so a cut cannot leave
    half a secret. The first, much larger cut keeps hostile megabytes away from the patterns."""
    text = " ".join(str(text)[:50_000].split())
    text = visible(redact(text[:4000])).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def label(text: str, limit: int = 80) -> str:
    """For names and paths that reach the model: a filename can carry instructions,
    so only a narrow character set survives and spaces do not."""
    text = redact(str(text)[-4000:])
    text = re.sub(r"[^A-Za-z0-9._/@:+~-]", "_", text)
    return text if len(text) <= limit else "..." + text[-(limit - 3):]
