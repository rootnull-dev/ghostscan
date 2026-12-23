"""Live progress on stderr. Shows only events the runner reported; silent when piped."""
from __future__ import annotations

import os
import sys
import threading
import time
from typing import Dict, Mapping, Optional

from ..model import RUNNING, EngineResult
from .style import Style, _is_tty, _width, cell_width

_FRAMES = "\u280b\u2819\u2839\u2838\u283c\u2834\u2826\u2827\u2807\u280f"
_CLEAR = "\r\x1b[2K"


class Progress:
    """Use as a context manager and pass the object itself as the runner's callback."""

    def __init__(self, stream=None, env: Optional[Mapping[str, str]] = None):
        env = os.environ if env is None else env
        self.stream = sys.stderr if stream is None else stream
        self.style = Style.detect(self.stream, env)
        self.columns = _width(self.stream, env)     # unclamped: a wrapped line cannot be cleared
        self.enabled = _is_tty(self.stream) and env.get("TERM") != "dumb"
        self._lock = threading.Lock()       # engines report from several threads
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running: Dict[str, str] = {}
        self._done = self._total = self._tick = 0
        self._start = time.monotonic()

    def __enter__(self) -> "Progress":
        self._start = time.monotonic()
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join()
            self._write(_CLEAR)

    def __call__(self, result: EngineResult, done: int, total: int) -> None:
        with self._lock:
            if result.status == RUNNING:
                self._running[result.id] = result.name
            else:
                self._running.pop(result.id, None)
            # Two threads can deliver their counts out of order.
            self._done, self._total = max(self._done, done), total

    def _spin(self) -> None:
        while not self._stop.is_set():
            self._write(_CLEAR + self._line())
            self._stop.wait(0.1)

    def _line(self) -> str:
        with self._lock:
            names = list(self._running.values())
            count = "%d/%d checks" % (self._done, self._total) if self._total else ""
        frames = _FRAMES if self.style.unicode else "|/-\\"
        frame = frames[self._tick % len(frames)]
        self._tick += 1
        tail = "  ".join(p for p in (count, "%ds" % (time.monotonic() - self._start)) if p)
        # One column stays free so the cursor cannot wrap onto a second line.
        room = self.columns - len(tail) - 5
        name = self.style.text(names[-1] if names else "Reading files")
        while name and cell_width(name) > room:
            name = name[:-1]
        return "%s %s  %s" % (self.style.paint(frame, "scan"), name, self.style.paint(tail, "muted"))

    def _write(self, text: str) -> None:
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):       # the terminal went away; the scan still matters
            self._stop.set()
