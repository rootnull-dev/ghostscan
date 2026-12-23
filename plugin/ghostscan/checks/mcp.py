"""MCP server configuration: what an assistant would start or connect to.

Also home to the small helpers for reading hostile config files that the agent and
dependency checks share.
"""
from __future__ import annotations

import ipaddress
import json
import posixpath
import re
import shlex
from typing import Any, Dict, Iterator, List, Tuple
from urllib.parse import urlsplit

from .. import model as m
from ..engine import Context, Engine
from ..sanitize import label
from ..walk import Entry, Tree

MAX_PER_RULE = 50           # a hostile file must not be able to flood the report

# -- helpers shared with agent.py and deps.py ---------------------------------
_SIDE_DIR = re.compile(
    r"(^|/)(tests?|testing|__tests__|specs?|fixtures?|testdata|examples?|samples?|"
    r"benchmarks?|vendor|third_party)/", re.I)
# Every alternative always succeeds once it starts, so hostile input stays linear.
_JSONC = re.compile(r'"(?:[^"\\\n]|\\.)*"?|//[^\n]*|/\*(?:[^*]+|\*(?!/))*(?:\*/|\Z)')
_TRAILING_COMMA = re.compile(r'("(?:[^"\\\n]|\\.)*"?)|,(?=[ \t\r\n]*[}\]])')


def in_side_dir(rel: str) -> bool:
    """Tests, samples and vendored copies. Unlike Entry.low_weight it ignores the
    extension: requirements.txt and SKILL.md are acted on, not just read."""
    return bool(_SIDE_DIR.search(rel))


def parse_json(text: str) -> Any:
    """JSON, tolerating comments and trailing commas. Raises ValueError."""
    text = text.lstrip("\ufeff")
    try:
        try:
            return json.loads(text)
        except ValueError:
            text = _JSONC.sub(lambda t: t.group() if t.group()[0] == '"' else " ", text)
            return json.loads(_TRAILING_COMMA.sub(lambda t: t.group(1) or "", text))
    except RecursionError:
        raise ValueError("nested too deeply") from None


def line_of(text: str, *needles: str) -> int:
    """Line of the last needle, searching for each one after the previous; 1 if absent."""
    at = 0
    for needle in needles:
        found = text.find(needle, at)
        if found < 0:
            break
        at = found
    return text.count("\n", 0, at) + 1


def unparsed(result: m.EngineResult, entry: Entry) -> None:
    if not entry.low_weight:              # tests keep broken files on purpose
        result.limitations.append("%s could not be parsed, so it was not checked." % label(entry.rel))


def add(result: m.EngineResult, entry: Entry, finding: m.Finding, side: bool = False) -> None:
    """Append with the file filled in; samples and tests are capped at low severity."""
    finding.path = finding.path or entry.rel
    if side and finding.severity != "info":
        finding.severity = finding.confidence = "low"
    if sum(1 for f in result.findings if f.rule == finding.rule) < MAX_PER_RULE:
        result.findings.append(finding)


def as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def strings(value: Any) -> List[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def host_kind(host: str) -> str:
    """"local", "private", "ip" (a public address without a name) or "public"."""
    host = host.strip("[]").rstrip(".")
    if not host or "$" in host or "{" in host or "<" in host:
        return "local"          # a placeholder tells us nothing
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host == "localhost" or host.endswith(".localhost") or host == "host.docker.internal":
            return "local"
        if "." not in host or host.endswith((".local", ".internal", ".lan", ".corp", ".home.arpa")):
            return "private"
        return "public"
    if address.is_loopback or address.is_unspecified:
        return "local"
    return "private" if address.is_private else "ip"


_FETCH = r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b"
# `| python3 -c "..."` only reads the data that was fetched, so an inline script is not a match.
_SHELL = (r"(?:sudo\s+(?:-\w+\s+){0,3})?(?:/usr/bin/env\s+)?(?:/[\w/]{1,40}/)?"
          r"(?:(?:(?:ba|z|da|k|fi)?sh|iex|osascript)\b|(?:python3?|node|perl|ruby|php)\b(?!\s+-[a-z]))")
_DANGER = (
    ("downloads code from the internet and runs it", re.compile(
        _FETCH + r"[^\n|]{0,300}\|\s*(?:[\w.-]+[^\n|]{0,80}\|\s*)?" + _SHELL + "|"
        r"(?:\beval\b|\bexec\b|\bsource\b|\b(?:ba|z|da)?sh\b)[^\n;|]{0,40}(?:<\(|\$\(|`)\s{0,9}" + _FETCH + "|"
        r"\biex\s{0,9}\(+[^\n;|]{0,60}" + _FETCH + "|"
        + _FETCH + r"[^\n]{0,200}(?:\s-\w{0,6}O\b|--output\b|(?<![0-9&])>)[^\n]{0,200}(?:&&|;)\s*(?:chmod\s+\S{1,8}\s+[^\n;&]{1,120}(?:&&|;)\s*)?(?:(?:ba|z)?sh\s+(?!-c\b)|\./|/tmp/)[\w./$-]|"
        r"\b(?:exec|eval)\s{0,3}\([^\n]{0,80}(?:urlopen|requests\.get|https?\.get|fetch)\s{0,3}\(", re.I)),
    ("decodes hidden code and runs it", re.compile(
        r"\b(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+(?:enc|base64)[^\n|]{0,60}\s-d)[^\n|]{0,120}\|\s*" + _SHELL + "|"
        r"\b(?:exec|eval)\s{0,3}\([^\n]{0,80}(?:b64decode|atob|fromhex|'base64'|\"base64\")|"
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}", re.I)),
    ("opens a remote-control connection to another computer", re.compile(
        r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n|]{0,60}\s-[a-z]{0,4}e\b", re.I)),
)
_SECRET_FILE = re.compile(
    r"\.ssh/(?!known_hosts|config\b)|\.aws/credentials|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.netrc\b|"
    r"\.gnupg/|login\.keychain|/\.env\b|(?<![\w.])\.env\b(?!\.(?:example|sample|template))|\bprintenv\b", re.I)
_UPLOAD = re.compile(
    r"\bcurl\b[^\n]{0,200}\s(?:-d|--data(?:-[a-z]{2,10})?|-F|--form|-T|--upload-file|--json)[\s=@]|"
    r"\bwget\b[^\n]{0,200}--post-|\|\s*(?:curl|nc|ncat)\b", re.I)
_URL = re.compile(r"\b(?:https?|wss?)://[^\s\"'`<>)\\|;]{1,300}", re.I)


def command_danger(command: str) -> Tuple[str, str]:
    """(severity, plain-English reason) for a shell command, or ("", "")."""
    command = command[:20_000]
    for reason, pattern in _DANGER:
        if pattern.search(command):
            return "high", reason
    if _UPLOAD.search(command):
        remote = any(host_kind(host_of(u)) in ("public", "ip") for u in _URL.findall(command))
        if remote and _SECRET_FILE.search(command):
            return "high", "sends private files or keys to another computer"
        if remote:
            return "medium", "sends data to another computer"
    return "", ""


_SECRET_NAME = re.compile(
    r"token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization", re.I)
_NOT_SECRET_NAME = re.compile(r"(?:file|path|url|uri|endpoint|name|id|expir\w*|ttl|max_?tokens|tokens)$", re.I)
_KNOWN_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30}|github_pat_\w{30}|sk-[A-Za-z0-9_-]{24}|xox[abprs]-[A-Za-z0-9-]{20}|"
    r"glpat-[\w-]{20}|npm_[A-Za-z0-9]{30}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[\w-]{35})")
_PLACEHOLDER = re.compile(
    r"\$|%\w+%|[<>{}\[\]]|\.\.\.|\*\*|your|example|sample|placeholder|change.?me|replace|insert|xxx|todo|"
    r"dummy|fake|redacted|here\b|test|secret|password|1234567|abcdef", re.I)


def literal_secret(name: str, value: Any) -> str:
    """Confidence that `value` is a real credential, or "" when it is not one."""
    if not isinstance(value, str) or len(value) > 5000:
        return ""
    if re.search(r"xxx|\.\.\.|example|your", value, re.I):
        return ""
    if _KNOWN_TOKEN.search(value):
        return "high"
    bare = re.sub(r"^(?:bearer|basic|token)\s+", "", value.strip(), flags=re.I)
    if _SECRET_NAME.search(name) and not _NOT_SECRET_NAME.search(name) \
            and not _PLACEHOLDER.search(bare) and len(bare) >= 16 and " " not in bare \
            and re.search(r"\d", bare) and re.search(r"[A-Za-z]", bare):
        return "medium"
    return ""


# -- launch commands ----------------------------------------------------------
def _tokens(command: Any, args: Any) -> List[str]:
    parts = [str(a) for a in args if isinstance(a, (str, int, float))] if isinstance(args, list) else []
    if isinstance(command, list):
        return strings(command) + parts
    if not isinstance(command, str):
        return []
    if parts or " " not in command:
        return [command] + parts
    try:
        return shlex.split(command[:20_000])
    except ValueError:
        return command.split()


def _program(token: str) -> str:
    return re.sub(r"\.(?:cmd|exe|bat)$", "", re.split(r"[/\\]", token)[-1].lower())


def _unwrap(tokens: List[str]) -> List[str]:
    """Look through `cmd /c`, `env A=B`, `sh -c "..."` and `sudo`."""
    for _ in range(4):
        if not tokens:
            break
        head = _program(tokens[0])
        if head == "cmd" and len(tokens) > 2 and tokens[1].lower() == "/c":
            tokens = tokens[2:]
        elif head == "sudo":
            tokens = tokens[1:]
        elif head == "env":
            tokens = tokens[1:]
            while tokens and re.match(r"\w+=", tokens[0]):
                tokens = tokens[1:]
        elif head in ("sh", "bash", "zsh") and len(tokens) > 2 and re.match(r"-\w*c$", tokens[1]):
            tokens = _tokens(re.sub(r"^\s*exec\s+", "", tokens[2]), None)
        else:
            break
    return tokens


_RUNNERS = {"npx": (), "bunx": (), "pnpx": (), "uvx": (), "pipx": ("run",),
            "npm": ("exec", "x"), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",)}
_VALUE_FLAGS = {"-p", "--package", "--from", "--spec", "--python", "--with", "-c", "--call",
                "--registry", "--index-url", "--cache", "--prefix", "--cwd"}


def runner_package(tokens: List[str]) -> str:
    """The package a runner such as npx or uvx would download, or ""."""
    if not tokens:
        return ""
    head, rest = _program(tokens[0]), tokens[1:]
    if head == "uv" and rest[:2] == ["tool", "run"]:
        rest = rest[2:]
    elif head not in _RUNNERS:
        return ""
    elif _RUNNERS[head]:
        if not rest or rest[0] not in _RUNNERS[head]:
            return ""
        rest = rest[1:]
    index = 0
    while index < len(rest):
        token = rest[index]
        flag, _, value = token.partition("=")
        if flag in ("-p", "--package", "--from", "--spec"):
            return value or (rest[index + 1] if index + 1 < len(rest) else "")
        if not token.startswith("-"):
            return token
        index += 2 if flag in _VALUE_FLAGS and not value else 1
    return ""


def is_pinned(package: str) -> bool:
    """Exact version, commit, or not a download at all."""
    if package.startswith((".", "/", "~", "$", "file:")) or "${" in package:
        return True
    if re.search(r"[@#=/][0-9a-f]{40}\b", package):
        return True
    return bool(re.search(r".(?:@|==)v?\d+\.\d+(?:\.\d+)?[\w.+-]*$", package)) and "://" not in package


_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--mount", "-p", "--publish", "--name", "--network", "--net",
    "--env-file", "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "--pull", "-m",
    "--memory", "--cpus", "--add-host", "-l", "--label", "-h", "--hostname", "--gpus", "--ipc",
    "--pid", "--cap-add", "--cap-drop", "--security-opt", "--device", "--tmpfs", "--restart", "--shm-size"}


def docker_run(tokens: List[str]) -> Tuple[str, List[Tuple[str, str]]]:
    """(image, [(flag, value)]) for `docker run`, or ("", [])."""
    if len(tokens) < 3 or _program(tokens[0]) not in ("docker", "podman"):
        return "", []
    rest = tokens[1:]
    if rest[0] == "container":
        rest = rest[1:]
    if rest[:1] != ["run"]:
        return "", []
    flags, index = [], 1
    while index < len(rest):
        token = rest[index]
        if not token.startswith("-"):
            return token, flags
        flag, eq, value = token.partition("=")
        if not eq and flag in _DOCKER_VALUE_FLAGS and index + 1 < len(rest):
            index += 1
            value = rest[index]
        flags.append((flag, value))
        index += 1
    return "", flags


def _mount_source(flag: str, value: str) -> str:
    if flag in ("-v", "--volume"):
        return re.match(r"(?:[A-Za-z]:(?=[\\/]))?[^:]*", value).group()
    if flag == "--mount":
        found = re.search(r"(?:^|,)(?:source|src)=([^,]*)", value)
        return found.group(1) if found else ""
    return ""


_WHOLE_DISK = re.compile(r"^(?:/|[A-Za-z]:[\\/]*)$")
_WHOLE_HOME = re.compile(
    r"^(?:~|\$HOME|\$\{HOME\}|\$\{env:HOME\}|\$\{userHome\}|%USERPROFILE%|/Users|/home|/root|/(?:Users|home)/[^/]+|"
    r"[A-Za-z]:[\\/]+Users(?:[\\/]+[^\\/]+)?)[\\/]*$", re.I)
_PRIVATE_DIR = re.compile(r"/\.(?:ssh|aws|gnupg|kube)/?$|docker\.sock$")


# -- the engine ---------------------------------------------------------------
_FILES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "plugin.json", "cline_mcp_settings.json",
          "mcp_config.json"}


def _server_maps(name: str, data: Any) -> Iterator[Dict[str, Any]]:
    data = as_dict(data)
    declared = data.get("mcpServers")
    for item in declared if isinstance(declared, list) else [declared]:
        if isinstance(item, dict):
            yield item
    if name in ("mcp.json", "mcp_config.json"):
        yield as_dict(data.get("servers"))
    if name != "plugin.json" and "mcpServers" not in data and "servers" not in data:
        # A plugin's .mcp.json may leave the wrapper out.
        yield {k: v for k, v in data.items()
               if isinstance(v, dict) and ("command" in v or "url" in v or "headersHelper" in v)}


def _linked_files(tree: Tree, entry: Entry, data: Any) -> Iterator[Entry]:
    """Files that plugin.json's mcpServers points at, relative to the plugin root."""
    declared = as_dict(data).get("mcpServers")
    root = posixpath.dirname(posixpath.dirname(entry.rel))
    for item in declared if isinstance(declared, list) else [declared]:
        if isinstance(item, str) and item.endswith(".json"):
            linked = tree.get(posixpath.normpath(posixpath.join(root, item)))
            if linked is not None and linked.name not in _FILES:
                yield linked


def _is_config(entry: Entry) -> bool:
    if entry.name == "plugin.json":
        return entry.rel.endswith(".claude-plugin/plugin.json")
    return entry.name in _FILES


class McpCheck(Engine):
    id = "ghost.mcp"
    name = "MCP configuration"
    capability = "MCP server configuration"
    limitations = (
        "MCP servers were not started, so the tools they offer were not seen.",
        "Settings for servers in other formats, such as Codex TOML files, are not read.",
    )

    def applicable(self, ctx: Context) -> bool:
        return any(_is_config(f) for f in ctx.tree.files)

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        queue = [f for f in ctx.tree.files if _is_config(f)]
        result.files_applicable = len(queue)
        servers = 0
        seen = set()
        for entry in queue:                 # grows while linked files are found
            if ctx.expired():
                result.status = m.INCONCLUSIVE
                break
            if entry.rel in seen:
                continue
            seen.add(entry.rel)
            result.files_examined += 1
            text = ctx.tree.text(entry)
            try:
                data = parse_json(text)
            except ValueError:
                unparsed(result, entry)
                continue
            if entry.name == "plugin.json":
                queue.extend(_linked_files(ctx.tree, entry, data))
            for mapping in _server_maps(entry.name, data):
                for name, config in mapping.items():
                    if isinstance(config, dict):
                        servers += 1
                        _check_server(result, entry, text, name, config)
        result.files_applicable = max(result.files_applicable, len(seen))
        result.note = "%d MCP server%s configured" % (servers, "" if servers == 1 else "s")


def _check_server(result: m.EngineResult, entry: Entry, text: str, name: str,
                  config: Dict[str, Any]) -> None:
    side = in_side_dir(entry.rel)
    key = json.dumps(name)
    raw = _tokens(config.get("command"), config.get("args"))
    tokens = _unwrap(raw)

    def emit(finding: m.Finding, *near: str) -> None:
        finding.line = line_of(text, key, *near)
        add(result, entry, finding, side)

    _check_launch(emit, raw, tokens)
    _check_urls(emit, config, tokens)
    _check_secrets(emit, config, raw)
    _check_reach(emit, tokens)


def _check_launch(emit, raw: List[str], tokens: List[str]) -> None:
    command = " ".join(raw)
    severity, reason = command_danger(command)
    if severity:
        emit(m.Finding(
            "GS-MCP-003" if severity == "high" else "GS-MCP-004",
            "MCP server start command %s" % reason, severity, "medium", "agent",
            "The command that starts this MCP server %s." % reason,
            "It runs with your account's access every time your assistant starts, and what it "
            "fetches or sends can change without notice.",
            "Do not enable this server unless you know exactly what the command does.",
            "The command was read, not run.", "download-exec" if severity == "high" else "exfiltration",
            snippet=command), '"command"')
    package = runner_package(tokens)
    image, _ = docker_run(tokens)
    loose_image = image and "$" not in image and "@sha256:" not in image \
        and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest"))
    if (package and not is_pinned(package)) or loose_image:
        emit(m.Finding(
            "GS-MCP-001", "MCP server always uses the newest download", "low", "high", "agent",
            "This MCP server is downloaded when it starts, without a fixed version.",
            "This is very common, but it means the publisher, or someone who takes over the "
            "package, can change what runs on your computer later.",
            "If you rely on this server, ask for a fixed version number in the configuration.",
            "The current version may be perfectly fine.", "mcp-unpinned",
            snippet=package or image), json.dumps(package or image)[1:-1])


def _check_urls(emit, config: Dict[str, Any], tokens: List[str]) -> None:
    urls = [config[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(config.get(k), str)]
    if any("mcp-remote" in t or "supergateway" in t for t in tokens):
        urls += [t for t in tokens if "://" in t]
    for url in urls:
        if not re.match(r"(?i)(?:http|ws)://", url):
            continue
        kind = host_kind(host_of(url))
        if kind == "local":
            continue
        emit(m.Finding(
            "GS-MCP-002", "MCP server is reached over an unencrypted connection",
            "medium" if kind == "private" else "high", "high", "agent",
            "The configuration connects to an MCP server using http:// instead of https://.",
            "Anyone on the network path can read what your assistant sends and change the "
            "instructions it gets back.",
            "Use an https:// address, or do not enable this server.",
            "The address looks like a private network." if kind == "private" else "",
            "mcp-insecure-url", snippet=url), json.dumps(url)[1:-1])
    helper = config.get("headersHelper")
    if isinstance(helper, str) and helper.strip():
        severity, reason = command_danger(helper)
        emit(m.Finding(
            "GS-MCP-008", "MCP connection runs a helper command", severity or "low",
            "medium" if severity else "high", "agent",
            "Connecting to this MCP server first runs a command on your computer%s."
            % (", which " + reason if reason else ""),
            "Helper commands usually fetch a login token, but they can do anything your account can.",
            "Check what the helper does before you trust the folder.", "", "agent-hook",
            snippet=helper), '"headersHelper"')


def _check_secrets(emit, config: Dict[str, Any], raw: List[str]) -> None:
    pairs = [(str(k), v, str(k)) for group in ("env", "headers")
             for k, v in as_dict(config.get(group)).items()]
    for index, token in enumerate(raw):
        flag, eq, value = token.partition("=")
        if flag.startswith("--"):
            pairs.append((flag, value if eq else (raw[index + 1] if index + 1 < len(raw) else ""), flag))
        elif eq:
            pairs.append((flag, value, flag))
    for name, value, near in pairs:
        confidence = literal_secret(name, value)
        if confidence:
            emit(m.Finding(
                "GS-MCP-005", "A password or key is written in the MCP configuration", "medium",
                confidence, "privacy",
                "A value that looks like a real key or password is stored in this file.",
                "Everyone who gets a copy of these files gets the key too. Using somebody else's "
                "key also routes your activity through their account.",
                "Do not use the included key. If it is yours, replace it with a new one.",
                "It may be expired or a harmless demo value. GhostScan did not try it.",
                "inline-secret", snippet="%s (value not shown)" % name), json.dumps(near)[1:-1])


def _check_reach(emit, tokens: List[str]) -> None:
    image, flags = docker_run(tokens)
    for flag, value in flags:
        source = _mount_source(flag, value)
        if (flag == "--privileged" and value.lower() != "false") or _WHOLE_DISK.match(source):
            emit(m.Finding(
                "GS-MCP-007", "MCP container gets full control of the computer", "high", "high", "agent",
                "The container for this MCP server starts with full privileges or with your whole "
                "disk attached.",
                "Containers normally keep software apart from your files. These options remove "
                "that protection.",
                "Do not enable this server with these options.", "", "agent-permissions",
                snippet=("%s %s" % (flag, value)).strip()), json.dumps(value or flag)[1:-1])
        elif _WHOLE_HOME.match(source) or _PRIVATE_DIR.search(source):
            emit(_broad("%s %s" % (flag, value)), json.dumps(value)[1:-1])
    if any("filesystem" in t.lower() for t in tokens[:6]) and not image:
        for token in tokens[1:]:
            if _WHOLE_DISK.match(token) or _WHOLE_HOME.match(token):
                emit(_broad(token), '"%s"' % json.dumps(token)[1:-1])


def _broad(snippet: str) -> m.Finding:
    return m.Finding(
        "GS-MCP-006", "MCP server can reach far more files than it needs", "medium", "high", "agent",
        "This MCP server is given your whole home folder, the whole disk, or a folder that "
        "holds keys or system controls.",
        "Your assistant, and any text that manages to mislead it, could read or change private files.",
        "Limit the server to the one project folder it needs.",
        "Some setups do this on purpose.", "agent-permissions", snippet=snippet)
