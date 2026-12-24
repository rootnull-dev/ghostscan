"""GhostGuard: notices when a shell command is about to bring in software.

It adds a prompt, a block or a note. It never returns "allow", so it can only make
Claude Code stricter and never skips a permission check.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from .shell import (CLONE, COPY, DIRECT, LOCAL, MANIFESTS, PACKED, PIPED, REGISTRY, SCRIPT, UNCLEAR,
                    UNPACK, URL, Action, git_root, house, parse)

# Slower imports (hashlib, the engine) happen only once a command matters.

BUDGET = 45.0            # seconds for all folders of one command together
# A hostile file could still make one pattern very slow. The work runs in a process of its
# own that is stopped after this long, before Claude Code's own limit in hooks.json.
WATCHDOG, WATCHDOG_TYPED = 60.0, 140.0


def _digest(*parts: str) -> str:
    import hashlib
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:20]


def _concern(a, path: str) -> str:
    """What an approval covers: this folder, these findings and the content of the files
    they are in. Anything new is a new question."""
    import hashlib
    from . import model as m
    if a.verdict != m.CAUTION:
        return _digest(path, a.verdict, a.artifact.fingerprint)
    base = path if os.path.isdir(path) else os.path.dirname(path)
    parts = [path, a.verdict, a.artifact.fingerprint if a.partial else ""]
    for f in a.findings:
        parts.append("%s|%s|%d|%s" % (f.rule, f.path, f.occurrences, f.snippet))
        if f.severity not in ("critical", "high", "medium"):
            continue
        for place in [f.path] + [re.sub(r":\d+$", "", where) for where in f.locations]:
            try:
                with open(os.path.join(base, place), "rb") as handle:
                    parts.append(hashlib.sha256(handle.read(50_000_000)).hexdigest())
            except OSError:
                parts.append(a.artifact.fingerprint)
        if f.occurrences > len(f.locations) + 1:
            parts.append(a.artifact.fingerprint)
    return _digest(*parts)


def _empty(path: str) -> bool:
    try:
        return os.path.isdir(path) and not set(os.listdir(path)) - {".git"}
    except OSError:
        return False


def _broad(path: str) -> bool:
    """Folders that hold everything, where a review would say nothing about one project."""
    path = os.path.realpath(path)
    home = os.path.realpath(os.path.expanduser("~"))
    shared = ["/tmp", "/var/tmp", "/usr", "/usr/local", "/usr/bin", "/usr/local/bin", "/opt", "/etc",
              "/var", "/opt/homebrew", "/opt/homebrew/bin", os.environ.get("TMPDIR") or "/tmp"]
    shared += [os.path.join(home, name) for name in ("Desktop", "Documents", "Downloads", ".local", ".local/bin", "bin")]
    return os.path.dirname(path) == path or (home + os.sep).startswith(path + os.sep) \
        or path in {os.path.realpath(p) for p in shared}


def _project(folder: str) -> str:
    """The whole project around a folder: parent files such as .npmrc steer an install too."""
    root = git_root(folder)
    if root and not _broad(root):
        return root
    best, current = folder, folder
    for _ in range(6):
        current = os.path.dirname(current)
        if _broad(current):
            break
        if any(os.path.exists(os.path.join(current, name)) for name in MANIFESTS):
            best = current
    return best


def _locate(action: Action) -> Tuple[str, str]:
    """(what to review, why it cannot be reviewed)"""
    target = action.target
    if action.kind == COPY and os.path.isdir(target) and not _broad(target):
        return target, ""                       # only what is copied counts, not the project around it
    if os.path.isdir(target):
        return ("", "it is a shared folder with many unrelated files") if _broad(target) \
            else (_project(target), "")
    if not os.path.isfile(target):
        return "", "it is not there yet"
    if PACKED.search(target):
        return "", "it is a packed file, and GhostScan only reads files that are unpacked"
    folder = os.path.dirname(target)
    return target if action.kind == COPY or _broad(folder) else _project(folder), ""


def _name(target: str) -> str:
    from .sanitize import label
    return label(target, 90)


class Guard:
    def __init__(self, data: Dict[str, Any], env):
        from .cache import Store, data_dir
        from .service import Settings
        self.data = data
        self.settings = Settings(env)
        self.store = Store(data_dir())
        self.session_id = str(data.get("session_id", ""))
        self.note = self.store.session(self.session_id)
        self.store.record(str(data.get("hook_event_name", "")))
        self.messages: List[str] = []
        self.reviewed: List[Any] = []       # what this event reviewed, to record what was done about it
        self.context: List[str] = []
        self.deadline = time.monotonic() + BUDGET

    def review(self, path: str, place: str = ""):
        """None when the time for this command is used up. `place`: where it is about to be put,
        because that decides which files an assistant will read as instructions."""
        from .engine import Options
        from .service import review
        left = self.deadline - time.monotonic()
        if left < 2:
            return None
        if place:
            place = (place if os.path.isdir(path) else os.path.dirname(place)).rstrip("/") + "/"
        return review(path, self.store, Options(self.settings.mode, self.settings.online, budget=left),
                      place=place)

    def tell(self, a, key: str) -> None:
        """Show a result once per session; the model gets the compact form, once."""
        from .report.render import model_context, notice
        if key in self.note["seen"]:
            return
        self.note["seen"].append(key)
        self.messages.append(notice(a, None if a.cached else self._difference(a), accepted=self._accepted(a)))
        if self.settings.mode != "local":
            self.context.append(model_context(a))

    def _accepted(self, a):
        from .decisions import matching
        try:
            return matching(self.store, a)
        except Exception:        # then everything is shown as open
            return {}

    def _difference(self, a):
        from .compare import between
        try:
            return between(self.store, a, nearest=True)[0]
        except Exception:        # an extra line about the past must never cost the review itself
            return None

    # -- before the command runs ------------------------------------------------
    def before(self, actions: List[Action]) -> Dict[str, Any]:
        from . import model as m
        rank = {"": 0, "ask": 1, "deny": 2}
        decision, reasons = "", []
        blocked = False

        def want(level: str, reason: str) -> None:
            nonlocal decision
            if rank[level] > rank[decision]:
                decision = level
            reasons.append(reason)

        mode = self.settings.response
        background = bool(self.data["tool_input"].get("run_in_background"))
        use = str(self.data.get("tool_use_id", ""))
        done, asked = set(), []
        for action in actions:
            if action.kind == CLONE:
                if action.fresh or background:
                    self._unseen(action, "deny", want, "A download is reviewed as soon as it arrives, "
                                 "which cannot work while it runs in the background. Run it as a "
                                 "normal command.")
            elif action.fresh:
                self._unseen(action, "deny", want, "A download is reviewed before it is installed or "
                             "run, and this command does both at once. Run the download as its own "
                             "command first, then the rest.")
            elif action.kind == PIPED:
                self._unseen(action, "ask", want, "This downloads a script from %s and runs it "
                             "immediately, so nobody can review it first. Safer: save it to a "
                             "folder, scan that folder, then run it." % _name(action.target))
            elif action.kind == DIRECT:
                self._unseen(action, "ask", want, "%s would install %s straight from its source "
                             "address. GhostScan cannot see the contents until they are on this "
                             "computer. Safer: clone it first, let GhostScan review the folder, "
                             "then install from there." % (action.label, _name(action.target)))
            elif action.kind == UNPACK:
                self._unseen(action, "ask", want, "This would put files straight into %s, which your "
                             "assistant loads from, and GhostScan cannot see them until they are "
                             "unpacked. Safer: unpack them in another folder first, let GhostScan "
                             "review that, then copy them over." % _name(action.target))
            elif action.kind == UNCLEAR:
                self._unseen(action, "ask", want, "It was not possible to work out %s, so it was not "
                             "reviewed. Safer: use a plain command that names the folder or package."
                             % _name(action.target))
            elif action.kind == REGISTRY:
                self._unseen(action, "ask" if mode == "strict" else "", want,
                             "%s package %s is downloaded during the install, so GhostScan has not "
                             "inspected it." % (action.label, _name(action.target))
                             if not action.label.startswith(("Claude", "MCP", "editor")) else
                             "%s %s runs with your permissions and GhostScan has not inspected it."
                             % (action.label, _name(action.target)))
            elif action.kind in (LOCAL, SCRIPT, COPY):
                path, problem = _locate(action)
                if not problem and (path, action.place) in done:
                    continue
                done.add((path, action.place))
                a = None if problem else self.review(path, action.place)
                if a is None:
                    self._unseen(action, "ask", want, "%s was not reviewed: %s." % (
                        _name(action.target), problem or "the review of the other folders took too long"))
                    continue
                key = _concern(a, path)
                self.tell(a, key)
                self.reviewed.append(a)
                a.taken = m.REVIEWED if a.verdict == m.LOW_RISK else \
                    m.NO_ACTION if key in self.note["ok"] or _empty(path) else m.NOTIFIED
                if a.verdict == m.HIGH_RISK:
                    level = {"notify": "", "ask": "ask", "strict": "deny"}[mode]
                elif a.verdict == m.LOW_RISK or key in self.note["ok"] or _empty(path):
                    level = ""
                else:
                    level = "" if mode == "notify" else "ask"
                if level:
                    want(level, _gate_text(a))
                    blocked = blocked or level == "deny"
                    if level == "ask":
                        asked.append(key)
        if asked:
            self.note["asked"][use] = asked
        clones = [a.target for a in actions if a.kind == CLONE and a.target]
        if clones:                     # the folder is resolved now; later the cwd may differ
            self.note["clones"][use] = clones
        out: Dict[str, Any] = {}
        # One command, one outcome: what stops it stops every folder in it.
        taken = {"deny": m.BLOCKED if blocked else m.PAUSED, "ask": m.ASKED, "": ""}[decision]
        for a in self.reviewed:
            a.taken = taken or a.taken
        if decision == "deny":
            reasons.append("Action: %s. %s" % (taken, m.TAKEN[taken]))
        if decision:
            out["hookSpecificOutput"] = {
                "hookEventName": "PreToolUse", "permissionDecision": decision,
                "permissionDecisionReason": "GhostScan: " + "\n\n".join(reasons)}
        order = (m.NOTIFIED, m.NO_ACTION, m.REVIEWED)
        return self._finish(out, "PreToolUse", taken or min(
            [a.taken for a in self.reviewed] or [m.NOTIFIED], key=order.index))

    def _unseen(self, action: Action, level: str, want, text: str) -> None:
        if self.settings.response == "notify":
            level = ""
        if level:
            want(level, text)
            return
        key = _digest(action.kind, action.target)
        if key not in self.note["seen"]:
            self.note["seen"].append(key)
            self.messages.append("GhostScan / NOT REVIEWED: " + text)

    # -- after the command ran ----------------------------------------------------
    def after(self, actions: List[Action]) -> Dict[str, Any]:
        from . import model as m
        event = str(self.data.get("hook_event_name"))
        use = str(self.data.get("tool_use_id", ""))
        approved = self.note["asked"].pop(use, [])
        if event == "PostToolUse":
            self.note["ok"] += approved         # this session, these exact findings only
        clones = self.note["clones"].pop(use, None)
        if clones is None:
            clones = [a.target for a in actions if a.kind == CLONE]
        elif any(a.kind == CLONE and not a.target for a in actions):
            clones = clones + [""]
        if any(a.kind == CLONE for a in actions) and (
                self.data["tool_input"].get("run_in_background") or any(a.kind == CLONE and a.fresh for a in actions)):
            self.messages.append("GhostScan / NOT REVIEWED: the clone runs in the background. Review the "
                                 "folder with /ghostscan when it has finished.")
            return self._finish({}, event, m.NOTIFIED)
        there = [p for p in dict.fromkeys(clones) if p and os.path.exists(p)]
        if event == "PostToolUse" and clones and not there and all(clones):
            self.messages.append("GhostScan / NOT REVIEWED: %s was not there after the command "
                                 "finished." % _name(clones[0]))
        for path in there + ([""] if "" in clones else []):
            a = self.review(path, (house(path) or ("", ""))[1]) if path else None
            if a is not None:
                self.tell(a, _concern(a, path))
                self.reviewed.append(a)
            else:
                self.messages.append("GhostScan / NOT REVIEWED: %s. Review it with /ghostscan "
                                     "followed by the folder." % (
                                         _name(path) + " (the time ran out)" if path else
                                         "this clone went to a folder GhostScan could not work out"))
        return self._finish({}, event, m.REVIEWED if self.reviewed else m.NOTIFIED)

    def _finish(self, out: Dict[str, Any], event: str, taken: str) -> Dict[str, Any]:
        from . import model as m
        for a in self.reviewed:
            try:
                self.store.mark(a, a.taken)
            except OSError:
                pass      # only the history is affected
        if self.messages:
            out["systemMessage"] = "%s\nAction: %s. %s" % (
                "\n\n".join(self.messages)[:9300], taken, m.TAKEN[taken])
        if self.context:
            specific = out.setdefault("hookSpecificOutput", {"hookEventName": event})
            specific["additionalContext"] = "\n".join(self.context)[:4000]
        for name in ("seen", "ok"):
            self.note[name] = self.note[name][-200:]
        for name in ("asked", "clones"):
            self.note[name] = dict(list(self.note[name].items())[-50:])
        try:
            self.store.save_session(self.session_id, self.note)
        except OSError:
            pass          # worst case the user is asked or told again
        return out


def _gate_text(a) -> str:
    from .sanitize import label
    lines = ["%s in %s." % (a.verdict, label(a.artifact.name, 60))]
    for f in a.findings[:3]:
        if f.severity not in ("critical", "high", "medium"):
            break
        where = " (%s%s)" % (label(f.path, 60), ":%d" % f.line if f.line else "") if f.path else ""
        lines.append("- %s%s" % (f.title, where))
    lines.append(a.action)
    return "\n".join(lines)


# -- typed commands, answered without a model request ---------------------------
_COMMANDS = {"ghostscan": "scan", "scan": "scan", "report": "report", "history": "history",
             "status": "status", "settings": "settings", "help": "help",
             "diff": "diff", "doctor": "doctor", "demo": "demo", "collection": "collection", "installed": "installed",
             "decisions": "decisions", "export": "export"}


def answer(data: Dict[str, Any], env) -> Dict[str, Any]:
    name = str(data.get("command_name", ""))
    if data.get("command_source") not in (None, "", "plugin"):
        return {}
    if not (name == "ghostscan" or name.startswith("ghostscan:")):
        return {}
    command = _COMMANDS.get(name.split(":")[-1])
    if not command:
        return {}
    import shlex
    try:
        args = shlex.split(str(data.get("command_args", "")), posix=os.name != "nt")
    except ValueError:
        args = str(data.get("command_args", "")).split()
    if command == "scan" and any(URL.search(a) or re.match(r"^(?:www\.)?github\.com/", a) for a in args):
        return {}             # needs a download, which the skill walks Claude through
    from .cache import Store, data_dir
    from .cli import run_text
    Store(data_dir()).record("UserPromptExpansion")
    text = run_text([command] + args, str(data.get("cwd") or "."), env)
    return {"decision": "block", "reason": text[:9500],
            "hookSpecificOutput": {"hookEventName": "UserPromptExpansion",
                                   "suppressOriginalPrompt": True}}


def _actions(data: Dict[str, Any]) -> List[Action]:
    raw = data.get("tool_input")
    command = raw.get("command", "") if isinstance(raw, dict) else ""
    if not isinstance(command, str):
        raise ValueError("the command is not text")
    return parse(command, str(data.get("cwd") or os.getcwd()), data.get("tool_name") == "PowerShell")


def handle(data: Dict[str, Any], env) -> Dict[str, Any]:
    """The whole answer to one hook event."""
    event = data.get("hook_event_name")
    if event == "UserPromptExpansion":
        return answer(data, env)
    actions = _actions(data)
    if not actions or event not in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
        return {}
    guard = Guard(data, env)
    if not guard.settings.auto_review:
        return {}
    return guard.before(actions) if event == "PreToolUse" else guard.after(actions)


def worker(text: str) -> int:
    sys.stdout.write(json.dumps(handle(json.loads(text), os.environ)))
    return 0


def _supervise(text: str, limit: float) -> Dict[str, Any]:
    """Runs `worker` in a process that can be stopped, whatever it is stuck on."""
    import signal
    import subprocess
    entry = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "scripts", "ghostscan.py")
    process = subprocess.Popen([sys.executable, "-I", entry, "hook-worker"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=os.name == "posix")
    try:
        out, errors = process.communicate(text.encode("utf-8"), timeout=limit)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        process.kill()
        process.communicate()
        raise RuntimeError("the review took longer than %d seconds and was stopped" % limit) from None
    if process.returncode:
        last = errors.decode("utf-8", "replace").strip().splitlines()[-1:] or ["no message"]
        raise RuntimeError("the review stopped early: " + last[0])
    answer_ = json.loads(out.decode("utf-8"))
    return answer_ if isinstance(answer_, dict) else {}


def main(text: str) -> int:
    data: Dict[str, Any] = {}
    out: Dict[str, Any] = {}
    try:
        raw = json.loads(text)
        data = raw if isinstance(raw, dict) else {}
        typed = data.get("hook_event_name") == "UserPromptExpansion"
        # Long commands are read only where they can be stopped.
        if typed or len(text) > 8000 or _actions(data):
            out = _supervise(json.dumps(data), WATCHDOG_TYPED if typed else WATCHDOG)
    except Exception as error:   # a broken guard must be loud, and must not claim a pass
        from .sanitize import clean
        why = str(error) if isinstance(error, RuntimeError) else "%s: %s" % (type(error).__name__, error)
        warning = "GhostScan could not review this step (%s). Treat it as not reviewed." % clean(why, 200)
        out = {"systemMessage": warning}
        event = data.get("hook_event_name")
        if event == "UserPromptExpansion":
            out = {"decision": "block", "reason": warning}
        elif event == "PreToolUse" and os.environ.get("CLAUDE_PLUGIN_OPTION_RESPONSE", "ask") != "notify":
            out["hookSpecificOutput"] = {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                         "permissionDecisionReason": warning}
    if out:
        sys.stdout.write(json.dumps(out))      # ASCII only, so no console encoding can break it
    return 0
