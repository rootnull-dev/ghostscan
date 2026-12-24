"""Ghost Permissions: what access the software may need, from findings and plain signs in the files.

This never changes a verdict and never claims that something happens: nothing was run.
- UNEXPECTED: serious evidence of this access.
- REVIEW REQUIRED: a finding or a line of code points to it, and the project does not declare it.
- EXPECTED: the project declares it openly in a setting made for that, and nothing speaks against it.
- UNKNOWN: the checks finished and saw no sign. Absence of a sign proves nothing.
- NOT ASSESSED: the check that would have looked did not finish.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from . import model as m
from .walk import Tree

# (id, name, the signals it is made of)
GROUPS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("files", "Files and folders", ("read", "changes")),
    ("network", "Internet access", ("network",)),
    ("services", "External services", ("services",)),
    ("system", "System changes", ("elevated",)),
    ("background", "Background activity", ("background",)),
    ("account", "Account-related access", ("sensitive", "environment")),
    ("install", "Installation permissions", ("install",)),
    ("assistant", "AI assistant permissions", ("assistant",)),
)
NAMES = tuple((key, name) for key, name, _signals in GROUPS)
MEANS = {
    "files": "It could read, change or delete documents and code you can open.",
    "network": "It could send information out or bring new content in.",
    "services": "It could pass what you work on to another company or tool.",
    "system": "It could change how your computer works or switch off a protection.",
    "background": "It could keep running or start again when you are not using it.",
    "account": "It could reach the passwords, keys or logins that protect your accounts.",
    "install": "It could add more software that nobody has reviewed yet.",
    "assistant": "It could change what your AI assistant does, or let it act without asking you.",
}

# Which findings speak about which signal. Topics are documented in ARCHITECTURE.md.
_TOPICS: Dict[str, Tuple[str, ...]] = {
    "download-exec": ("network", "install"), "install-script": ("install",), "dependency-source": ("install",),
    "known-malware": ("install",), "mcp-unpinned": ("install", "services"), "mcp-insecure-url": ("network", "services"),
    "exfiltration": ("network", "sensitive"), "credential-access": ("sensitive",),
    "reverse-shell": ("network", "elevated"), "miner": ("network", "background"),
    "persistence": ("background",), "agent-hook": ("background", "assistant"), "git-config-exec": ("background",),
    "security-bypass": ("elevated",), "agent-permissions": ("changes", "assistant"),
    "prompt-injection": ("assistant",), "hidden-text": ("assistant",),
}
_GROUP_OF = {signal: key for key, _name, signals in GROUPS for signal in signals}
MAX_CODE = 40_000_000           # bytes of code searched for signs; a fixed size keeps results repeatable


def _re(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.I)


# (cheap words that must be there, a call in code, a command in a shell or in a string that is run, what it means)
_NEVER = re.compile(r"(?!)")
_LEAD = r"(?:(?m:^)|[;&|(`\"',\[])\s{0,8}(?:sudo\s{1,3})?"
_END = r"(?=[\s\"'])"
_SIGNS: Dict[str, Tuple[Tuple[bytes, ...], "re.Pattern[str]", "re.Pattern[str]", str]] = {
    "network": (
        (b"http", b"fetch", b"socket", b"curl", b"wget", b"axios", b"invoke-", b"net.", b"iwr ", b"irm "),
        _re(r"\b(?:requests|httpx|axios|aiohttp|superagent|needle)\.\w{2,14}\s{0,3}\(|(?<!def )\burlopen\s{0,3}\(|\baxios\s{0,3}\(|"
            r"(?<![\w$.])(?<!def )(?<!function )(?<!func )(?<!fn )(?<!async )fetch\s{0,3}\(|\bhttps?\.(?:get|request)\s{0,3}\(|\bhttp\.client\.HTTPS?|"
            r"\bnew\s{1,3}(?:XMLHttpRequest|WebSocket)\b|\bsocket\.(?:socket|create_connection)\s{0,3}\(|"
            r"\bnet\.(?:connect|createConnection|Dial)\s{0,3}\(|\bhttp\.(?:Get|Post)\s{0,3}\(|\breqwest::"),
        _re(_LEAD + r"(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)" + _END),
        "Code here can connect to the internet."),
    "environment": (
        (b"environ", b"process.env", b"getenv", b"env::var", b"env.get", b"$env:", b"import.meta.env", b"env["),
        _re(r"\bos\.environ\b|\bgetenv\s{0,3}\(|\bprocess\.env\b|\benv::vars?\b|\bimport\.meta\.env\b|\bENV\s{0,2}\[|\bDeno\.env\b"),
        _re(r"\$env:\w"),
        "Code here reads environment variables."),
    "sensitive": (
        (b"keyring", b"getpass", b"find-generic-password", b"find-internet-password", b"get-credential"),
        _re(r"\bkeyring\.get_password\s{0,3}\(|\bgetpass\.getpass\s{0,3}\("),
        _re(r"\bfind-(?:generic|internet)-password\b|\bGet-Credential\b"),
        "Code here asks for or looks up a password."),
    "changes": (
        (b"write", b"open(", b"shutil", b"unlink", b"remove", b"rename", b"replace(", b"rm", b"mv", b"cp", b"mkdir",
         b"out-file", b"set-content", b"-item", b"tee "),
        _re(r"\bopen\s{0,3}\([^)\n]{1,200},\s{0,3}(?:mode\s{0,3}=\s{0,3})?[\"'][wax]b?\+?[\"']|\.write_(?:text|bytes)\s{0,3}\(|"
            r"(?<!def )(?<!function )\b(?:writeFile|appendFile|createWriteStream|copyFile|(?:unlink|rmdir|mkdir|rename|rm)(?=Sync))"
            r"(?:Sync)?\s{0,3}\(|\bfs(?:p|Promises|\.promises)?\.(?:rm|unlink|rmdir|mkdir|rename)\s{0,3}\(|"
            r"\bshutil\.(?:rmtree|move|copy\w{0,4})\s{0,3}\(|\bos\.(?:remove|unlink|rename|replace|makedirs|mkdir|WriteFile|Remove(?:All)?)\s{0,3}\(|"
            r"\bfs::(?:write|remove_\w{3,8}|rename)\b"),
        _re(_LEAD + r"(?:rm|mv|cp|mkdir|tee|set-content|out-file|remove-item|new-item|copy-item)" + _END),
        "Code here creates, changes or deletes files."),
    "install": (
        (b"install", b"npx", b"uvx", b"bunx", b" add "),
        _NEVER,
        _re(_LEAD + r"(?:(?:python3?\s{1,3}-m\s{1,3})?pip3?|uv\s{1,3}pip|pipx|npm|pnpm|yarn|bun|brew|gem|cargo|go|apt|apt-get|dnf|yum|choco|winget)"
            r"[\"',\s]{1,5}(?:-{1,2}[\w-]{1,20}[\"',\s]{1,5}){0,3}(?:install|add)\b|" + _LEAD + r"(?:npx|uvx|bunx)[\"',\s]{1,5}[-@\w]"),
        "Code here can install other software."),
    "elevated": (
        (b"sudo", b"doas", b"pkexec", b"runas", b"setuid", b"administrator privileges", b"chmod"),
        _re(r"\bos\.setuid\s{0,3}\("),
        _re(_LEAD.replace(r"(?:sudo\s{1,3})?", "") + r"(?:sudo|doas|pkexec)" + _END + r"|-Verb\s{1,3}RunAs\b|\bwith administrator privileges\b|"
            r"\bchmod\s{1,3}(?:[ugo]{0,3}\+s|[2467][0-7]{3})\b"),
        "Code here can ask for administrator rights."),
    "background": (
        (b"nohup", b"crontab", b"launchctl", b"systemctl", b"schtasks", b"pm2", b"disown", b"daemonize"),
        _re(r"(?<!def )\bdaemonize\s{0,3}\("),
        _re(_LEAD + r"(?:nohup" + _END + r"|crontab[\"',\s]{1,5}[-\w]|launchctl[\"',\s]{1,5}(?:load|bootstrap|submit)\b|"
            r"systemctl[\"',\s]{1,5}(?:--user[\"',\s]{1,5})?(?:enable|start)\b|schtasks[^\n]{0,40}/create|pm2[\"',\s]{1,5}start\b|disown\b)"),
        "Code here can keep something running or start it later."),
}
_NO_SIGN = "No sign of it in the files that were read."
_TOOLS = {"read": ("Read", "Grep", "Glob", "LS"), "changes": ("Write", "Edit", "MultiEdit", "NotebookEdit"),
          "network": ("WebFetch", "WebSearch"), "assistant": ("Bash", "Task", "Agent")}
_TOOL_LIST = re.compile(r"(?mi)^(?:allowed-tools|allowedTools|tools)\s*:([^\n]*(?:\n[ \t]+[^\n]*|\n-[^\n]*){0,200})")
_ENV_SAMPLE = re.compile(r"(?:^|/)\.?env[\w.-]*\.(?:example|sample|template)$|(?:^|/)(?:example|sample)\.env$", re.I)

Evidence = Tuple[str, str, int]         # basis, path, line
_WORST = {state: rank for rank, state in enumerate(m.ACCESS_STATES)}


def summarize(a: m.Assessment, ctx) -> None:
    """Fills `a.capabilities`. Called after the verdict, so it cannot influence it."""
    tree: Tree = ctx.tree
    finished = {e.id for e in a.engines if e.status == m.COMPLETED}
    # Without the code check there is no basis to say "no sign of it".
    looked = bool(tree.files) and not tree.truncated and "ghost.code" in finished
    signs, capped = _signs(tree) if looked else ({}, False)
    declared = _declared(ctx)
    a.capabilities = [min((_judge(signal, key, name, a, tree, signs, declared, looked, capped) for signal in signals),
                          key=lambda c: _WORST[c.state]) for key, name, signals in GROUPS]


def _judge(key: str, group: str, name: str, a: m.Assessment, tree: Tree, signs: Dict[str, Evidence],
           declared: Dict[str, Evidence], looked: bool, capped: bool) -> m.Capability:
    def result(state: str, evidence: Evidence, kind: str = m.NOTHING) -> m.Capability:
        from .sanitize import clean, redact, visible
        basis, path, line = evidence
        return m.Capability(group, name, state, clean(basis, 200), visible(redact(path)), line, kind)

    found = [f for f in a.findings if key in _TOPICS.get(f.topic, ()) and f.severity != "info"]
    for f in found:                          # sorted, most serious first
        # High confidence means a parsed setting; anything else is a pattern in the text.
        kind = m.CONFIGURED if f.confidence == "high" else m.REFERENCE
        if f.severity in ("critical", "high") and f.confidence != "low":
            return result(m.UNEXPECTED, ("%s." % f.title, f.path, f.line), kind)
        entry = tree.get(f.path)
        if f.severity != "low" or entry is None or not _aside(entry):     # not a test or sample
            return result(m.REVIEW_REQUIRED, ("%s." % f.title, f.path, f.line), kind)
    if key in declared:
        return result(m.EXPECTED, declared[key], m.CONFIGURED if key == "services" else m.DECLARED)
    if key in signs:
        return result(m.REVIEW_REQUIRED, signs[key], m.REFERENCE)
    if not looked:
        return result(m.NOT_ASSESSED, ("There was nothing to read." if not tree.files else
                                       "The check that looks for this did not finish.", "", 0))
    if key == "read":
        return result(m.UNKNOWN, ("A program you run can read the same files as you.", "", 0))
    return result(m.UNKNOWN, ("No sign of it in the first 40 MB of code." if capped else _NO_SIGN, "", 0))


def _aside(entry) -> bool:
    """Docs, tests and samples. A skill's own text is instructions, not documentation."""
    return entry.low_weight and not entry.runs


def _signs(tree: Tree) -> Tuple[Dict[str, Evidence], bool]:
    """The first line of code that shows each kind of access."""
    from .checks.code import POWERSHELL, SHELL, Source, language
    out: Dict[str, Evidence] = {}
    budget = MAX_CODE
    for entry in tree.files:
        if len(out) == len(_SIGNS):
            break
        if _aside(entry) or entry.binary and not entry.ext or entry.size < 3:
            continue
        head = tree.data(entry) if not entry.ext else b""
        lang = language(entry, head[:100])
        if not lang:
            continue
        data = tree.data(entry)
        budget -= len(data)
        if budget < 0:
            return out, True
        low = data.lower()
        source = None
        for key, (words, call, command, basis) in _SIGNS.items():
            if key in out:
                continue
            for word in words:           # a plain loop: this runs for every file, and any() costs double
                if word in low:
                    break
            else:
                continue
            source = source or Source(tree.text(entry), lang)
            at = _runs_here(source, words, call, command, lang in (SHELL, POWERSHELL))
            if at is not None:
                out[key] = (basis, entry.rel, source.line(at))
    return out, False


def _runs_here(source, words, call: "re.Pattern[str]", command: "re.Pattern[str]", shell: bool) -> Optional[int]:
    """Where it is really used: not in a comment, a message, or a variable that shares the name."""
    for pattern, in_string in ((call, False), (command, not shell)):
        for number, hit in enumerate(source.find(words, pattern)):
            if number > 40:
                break
            text = hit.group()
            at = hit.start() + len(text) - len(text.lstrip(" \t\n;&|(`\"',["))
            if source.role(at) == "run" and (not in_string or source._find_span(at)):
                return at
    return None


def _declared(ctx) -> Dict[str, Evidence]:
    """Access the project asks for openly, in a setting that exists for that purpose."""
    from .checks.agent import _front_matter
    from .checks.mcp import _is_config, _server_maps, host_kind, host_of, parse_json
    tree: Tree = ctx.tree
    out: Dict[str, Evidence] = {}
    for entry in tree.files:
        rel = "/" + tree.place + entry.rel
        skill = entry.name.lower() == "skill.md"
        if skill or entry.ext == ".md" and re.search(r"/(?:commands|agents)/", rel):
            text = _front_matter(tree.text(entry)[:20_000])
            listed = _TOOL_LIST.search(text)
            if skill:
                out.setdefault("read", ("An AI skill works on the files you use it with.", entry.rel, 0))
            if listed:
                line = text.count("\n", 0, listed.start()) + 1
                for key, tools in _TOOLS.items():
                    if re.search(r"(?<![\w(])(?:%s)(?![\w])" % "|".join(tools), listed.group(1)):
                        out.setdefault(key, ("The skill lists this among the tools it uses.", entry.rel, line))
        elif _ENV_SAMPLE.search(entry.rel):
            out.setdefault("environment", ("The project lists the variables it reads.", entry.rel, 0))
        elif _is_config(entry) and not entry.low_weight:
            try:
                maps = [v for one in _server_maps(entry.name, parse_json(tree.text(entry)))
                        for v in one.values() if isinstance(v, dict)]
            except ValueError:
                continue
            for config in maps:
                out.setdefault("services", ("The project sets up a tool server (MCP) for your assistant.", entry.rel, 0))
                url = next((config[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(config.get(k), str)), "")
                if url and host_kind(host_of(url)) != "local":
                    out.setdefault("network", ("The project connects to an MCP server.", entry.rel, 0))
                if isinstance(config.get("env"), dict) and config["env"]:
                    out.setdefault("environment", ("The MCP configuration names the variables it uses.", entry.rel, 0))
    if ctx.packages:
        out["install"] = ("The project lists %d package%s it needs." % (
            len(ctx.packages), "" if len(ctx.packages) == 1 else "s"), "", 0)
    return out


def concerns(a: m.Assessment) -> List[m.Capability]:
    """What belongs in a short report: serious evidence, or a finding that already asks for a look."""
    noted = {_GROUP_OF[key] for f in a.findings if f.severity in ("critical", "high", "medium")
             for key in _TOPICS.get(f.topic, ())}
    return [c for c in a.capabilities if c.state == m.UNEXPECTED or c.state == m.REVIEW_REQUIRED and c.id in noted]
