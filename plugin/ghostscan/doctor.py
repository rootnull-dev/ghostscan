"""Is GhostScan working? Keeps apart what is set up, what passed a test, and what Claude Code really did."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Mapping, Tuple

from . import __version__, model as m
from .cache import KEEP_REPORTS, Store
from .service import Settings, engines

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "UserPromptExpansion")
READY, PARTLY, ATTENTION = "READY", "PARTLY VERIFIED", "NEEDS ATTENTION"
Check = Tuple[str, str, str]


def _read(*parts: str) -> Dict:
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        value = json.load(handle)
    return value if isinstance(value, dict) else {}


def hook_command() -> List[str]:
    """What hooks.json tells Claude Code to start, or [] when an event is not set up."""
    try:
        hooks = _read("hooks", "hooks.json")["hooks"]
        found = [hooks[event][0]["hooks"][0] for event in EVENTS]
        commands = {tuple([h["command"]] + [a.replace("${CLAUDE_PLUGIN_ROOT}", ROOT) for a in h["args"]]) for h in found}
    except (OSError, ValueError, LookupError, TypeError, AttributeError):
        return []
    return list(commands.pop()) if len(commands) == 1 else []


def program(name: str) -> Tuple[str, bool]:
    """(full path, may it be started?). A program from the current folder may belong to inspected software."""
    found = shutil.which(name)
    if not found:
        return "", False
    here = os.path.realpath(os.getcwd()).rstrip(os.sep) + os.sep
    places = (os.path.abspath(found), os.path.realpath(found))
    return places[0], not any(p.startswith(here) or p.startswith(os.getcwd().rstrip(os.sep) + os.sep) for p in places)


def practice(command: List[str], env: Mapping[str, str]) -> str:
    """Sends a made-up install through the same program Claude Code starts. "" when it answered correctly.
    The install itself is never run: a hook only describes a command."""
    from . import demo
    with tempfile.TemporaryDirectory(prefix="ghostscan-check-") as work:
        folder = demo.write("risky", work)
        clean_env = {k: v for k, v in env.items() if not k.startswith("CLAUDE_PLUGIN_")}
        clean_env["CLAUDE_PLUGIN_DATA"] = os.path.join(work, "data")
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "npm install"},
                 "cwd": folder, "session_id": "self-test", "tool_use_id": "self-test"}
        try:
            done = subprocess.run(command, input=json.dumps(event).encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, cwd=work, env=clean_env, timeout=40)
            answer = json.loads(done.stdout.decode("utf-8", "replace") or "{}")
            decision = answer.get("hookSpecificOutput", {}).get("permissionDecision")
        except subprocess.TimeoutExpired:
            return "it did not answer in time"
        except (OSError, ValueError, AttributeError):
            return "it could not be started or gave no readable answer"
    return "" if decision == "ask" and m.HIGH_RISK in json.dumps(answer) else "it did not ask about a risky example"


def _seen(store: Store, *events: str) -> Tuple[str, str]:
    """(when, version) of the latest of these events that Claude Code sent."""
    state = store.state()
    found = [state[e] for e in events if isinstance(state.get(e), dict)]
    last = max(found, key=lambda s: str(s.get("at", "")), default={})
    from .sanitize import label
    return label(str(last.get("at", "")), 16).replace("T", " "), label(str(last.get("version", "")), 20)


def examine(store: Store, settings: Settings, env: Mapping[str, str]) -> Tuple[List[Check], str, List[str]]:
    """(checks, state, advice)"""
    checks: List[Check] = []
    advice: List[str] = []

    def bad(name: str, detail: str, fix: str, level: str = "bad") -> None:
        checks.append((level, name, detail))
        advice.append(fix)

    try:
        declared = str(_read(".claude-plugin", "plugin.json").get("version", ""))
    except (OSError, ValueError):
        declared = ""
    if declared == __version__:
        checks.append(("ok", "GhostScan %s" % __version__, "plugin files match"))
    else:
        bad("GhostScan %s" % __version__, "the plugin manifest does not match", "Update or reinstall the plugin.")
    checks.append(("ok", "Python %s" % sys.version.split()[0], "3.9 or newer is needed"))

    active = engines()
    checks.append(("ok", "Built-in checks", "%d loaded" % sum(1 for e in active if not e.external)))
    optional = [(e.name, bool(e.locate())) for e in active if e.external]
    there = [name for name, found in optional if found]
    checks.append(("info", "Optional engines", "%d of %d available%s. Missing ones are not a fault" % (
        len(there), len(optional), " (%s)" % ", ".join(there) if there else "")))
    missing = ["%s (%s)" % (e.name, e.capability[:1].lower() + e.capability[1:]) for e in active if e.external and e.name not in there]
    if missing:
        checks.append(("info", "Not available without them", ", ".join(missing)))
    checks.append(("info", "Privacy", ("package names and versions may be sent to osv.dev, because you turned online lookups on"
                                       if settings.online and "OSV-Scanner" in there else "nothing leaves this computer from GhostScan")
                   + {"local": ". Claude gets no results", "smart": ". Claude gets a short summary",
                      "explain": ". Claude gets a short summary and may explain it"}[settings.mode]))
    if os.name == "nt":
        checks.append(("info", "Windows", "on trial, so do not rely on automatic reviews here yet"))

    if settings.problems:
        bad("Settings", "not understood: %s. The default is used instead" % ", ".join(settings.problems),
            "Correct them with /config in Claude Code (look for GhostScan).", "warn")
    else:
        checks.append(("ok", "Settings", "response %s, mode %s" % (settings.response, settings.mode)))
    if store.writable():
        checks.append(("ok", "Local storage", "%d saved reviews" % len(store.history(KEEP_REPORTS))))
    else:
        bad("Local storage", "the data folder cannot be written", "Check the permissions of the data folder shown "
            "by /ghostscan:status. Reviews still work, but nothing is remembered.", "warn")

    wrong = _self_test()
    if wrong:
        bad("Self-test", "wrong result for %s" % ", ".join(wrong), "Reinstall the plugin. If this stays, please report it.")
    else:
        checks.append(("ok", "Self-test", "all four verdicts came out right on made-up examples"))

    command = hook_command()
    path, ours = program(command[0]) if command else ("", False)
    if not command or not os.path.isfile(os.path.join(ROOT, "scripts", "ghostscan.py")):
        bad("Automatic review, setup", "the hook configuration is incomplete", "Reinstall the plugin.")
    elif not path:
        bad("Automatic review, setup", "%s was not found" % command[0],
            "Claude Code starts GhostScan with \"%s\". Install Python 3.9 or newer so that this name works." % command[0])
    else:
        checks.append(("ok", "Automatic review, setup", "%d events configured" % len(EVENTS)))
        trouble = practice([path] + command[1:], env) if ours else ""
        if not ours:
            bad("Automatic review, practice run", "skipped, because %s is inside the current folder" % command[0],
                "Run /ghostscan:doctor from another folder.", "warn")
        elif trouble:
            bad("Automatic review, practice run", trouble, "Run /ghostscan:doctor again. If this stays, please report it.")
        else:
            checks.append(("ok", "Automatic review, practice run", "a made-up risky install was questioned"))

    when, version = _seen(store, "PreToolUse", "PostToolUse", "PostToolUseFailure")
    seen = False
    if not settings.auto_review:
        checks.append(("warn", "Automatic review, in Claude Code", "turned off in the settings"))
        advice.append("Automatic review is off. Turn it on with /config if you want it.")
    elif not when:
        checks.append(("warn", "Automatic review, in Claude Code", "not seen yet"))
        advice.append("To confirm it, ask Claude to clone any small repository, then run this again.")
    else:
        seen = version == __version__
        checks.append(("ok" if seen else "warn", "Automatic review, in Claude Code",
                       "last ran %s UTC with version %s" % (when, version or "unknown")))
        if not seen:
            advice.append("It has not run since the last update. Restart Claude Code if you just updated.")
    typed, _version = _seen(store, "UserPromptExpansion")
    checks.append(("ok", "Typed commands", "last answered %s UTC without a model request" % typed) if typed
                  else ("info", "Typed commands", "not seen yet"))
    checks.append(("info", "Other assistants", "manual reviews only, with no automatic hook"))
    state = ATTENTION if any(level == "bad" for level, _n, _d in checks) or settings.problems or not store.writable() \
        else READY if seen and ours else PARTLY
    return checks, state, advice


def _self_test() -> List[str]:
    from .demo import EXAMPLES, reviews
    try:
        return [word for word, a in reviews(list(EXAMPLES)) if a.verdict != EXAMPLES[word][1]]
    except Exception as error:      # the health check has to report trouble, not stop because of it
        return ["everything (%s)" % type(error).__name__]


def report(store: Store, settings: Settings, env: Mapping[str, str], style) -> str:
    from .report.trust import health
    return health(*examine(store, settings, env), style=style)
