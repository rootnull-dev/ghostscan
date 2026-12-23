"""Reads a shell command and says what software it would bring in. Runs nothing.

Not a full shell: enough quoting, variables, substitutions, pipes, here-documents and
wrappers to follow the commands people and assistants really write. What it cannot follow
is reported as UNCLEAR instead of being passed over.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

CLONE, LOCAL, SCRIPT = "clone", "local", "script"           # target: an absolute path; SCRIPT is one file
REGISTRY, DIRECT, PIPED = "registry", "direct", "piped"     # target: a name or an address
UNCLEAR = "unclear"                                         # target: what could not be followed
COPY, UNPACK = "copy", "unpack"             # into a folder an assistant loads from: the source; the folder


class Action(NamedTuple):
    kind: str
    target: str
    label: str = ""        # "npm", "pip", ...
    fresh: bool = False    # an earlier step of the same command downloads or changes it
    place: str = ""        # COPY: where it will sit, such as ".claude/skills/name"


MAX_COMMAND, MAX_DEPTH, MAX_STEPS = 300_000, 8, 5000
# Placeholders inside words. They cannot occur in the input: `parse` removes them first.
_NO, _NET, _VAR, _QVAR, _END = "\0", "\4", "\1", "\2", "\3"      # unknown, downloaded text, variable
_MARK = re.compile("([\1\2])([^\3]*)\3")
_SUB = "\5"                                   # inside a variable placeholder: result of $(...)
_CONTROL = re.compile("[\0-\5\r]")
_HEREDOC = re.compile(r"<<(-?)[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s;&|()<>'\"\\])+)")
_SLOW = 5.0                                    # seconds; a longer look counts as UNCLEAR


# -- words ----------------------------------------------------------------------
class Cmd:
    __slots__ = ("words", "op", "subs", "reads", "writes", "text")

    def __init__(self) -> None:
        self.words: List[str] = []
        self.op = ""                      # the operator after this command
        self.subs: List[str] = []         # $(...), `...` and <(...)
        self.reads: List[str] = []        # < file
        self.writes: List[str] = []       # > file
        self.text: Optional[str] = None   # << here-document


def _close(text: str, i: int, depth: int = 0) -> int:
    """Index of the ")" that ends a substitution whose content starts at `i`."""
    level, n = 1, len(text)
    waiting: List[Tuple[str, bool]] = []
    start = True                         # at the start of a word, where # begins a comment
    while i < n:
        c, fresh, start = text[i], start, False
        if c == "\\":
            i += 1
        elif c == "'":
            i = _ansi(text, i + 1)[1] - 1 if text[i - 1] == "$" else text.find("'", i + 1)
            if i < 0:
                return n
        elif c == '"':
            i += 1
            while i < n and text[i] != '"':
                if text[i] == "\\":
                    i += 1
                elif text.startswith("$(", i):
                    if depth > 20:
                        return n
                    i = _close(text, i + 2, depth + 1)
                i += 1
        elif c == "#" and fresh:
            i = text.find("\n", i)
            if i < 0:
                return n
            continue
        elif c == "<" and text.startswith("<<", i) and not text.startswith("<<<", i):
            match = _HEREDOC.match(text, i)
            if match:
                waiting.append((re.sub(r"['\"\\]", "", match.group(2)), bool(match.group(1))))
                i = match.end()
                continue
        elif c == "<":
            i += 2 if text.startswith("<<<", i) else 0
        elif c == "\n":
            start = True
            for stop, tabs in waiting:
                i = _body(text, i + 1, stop, tabs)[1] - 1
            waiting = []
        elif c == "(":
            level, start = level + 1, True
        elif c == ")":
            level -= 1
            if not level:
                return i
        elif c in " \t;&|":
            start = True
        i += 1
    return n


def _body(text: str, i: int, stop: str, tabs: bool) -> Tuple[str, int]:
    """A here-document from `i`: its text, and the index after the line that ends it."""
    lines = []
    while i < len(text):
        j = text.find("\n", i)
        j = len(text) if j < 0 else j
        line = text[i:j].lstrip("\t") if tabs else text[i:j]
        if line == stop or line.rstrip(" ") == stop:
            return "\n".join(lines), j + 1
        if line.startswith(stop) and line[len(stop):].lstrip()[:1] == ")":     # EOF) on one line
            return "\n".join(lines), i + text[i:j].index(stop) + len(stop)
        lines.append(line)
        i = j + 1
    return "\n".join(lines), i


def _ansi(text: str, i: int) -> Tuple[str, int]:
    """$'...' from after the quote: its value, and the index after the closing quote."""
    out = []
    while i < len(text) and text[i] != "'":
        if text[i] == "\\" and i + 1 < len(text):
            match = re.compile(r"x([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{1,4})").match(text, i + 1)
            if match:
                code = int(match.group(1) or match.group(3) or match.group(2), 8 if match.group(2) else 16)
                out.append(chr(code) if code > 5 else " ")
                i = match.end()
                continue
            out.append({"n": "\n", "t": "\t"}.get(text[i + 1], text[i + 1]))
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out), i + 1


def _brace(text: str, i: int, quoted: bool) -> int:
    """Index of the "}" that ends a ${...} whose content starts at `i`."""
    n, depth = len(text), 1
    while i < n:
        c = text[i]
        if c == "\\":
            i += 1
        elif c == "'" and not quoted:
            i = text.find("'", i + 1)
            if i < 0:
                return n
        elif text.startswith("$(", i):
            i = _close(text, i + 2)
        elif text.startswith("${", i):
            depth, i = depth + 1, i + 1
        elif c == "}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return n


def _dollar(text: str, i: int, cmd: Cmd, quoted: bool) -> Tuple[str, int]:
    """Reads `$...` or a backtick at `i`; returns a placeholder and the next index."""
    mark = _QVAR if quoted else _VAR
    if text[i] == "`":
        end = i + 1
        while end < len(text) and text[end] != "`":
            end += 2 if text[end] == "\\" else 1
        cmd.subs.append(text[i + 1:end].replace("\\`", "`"))
        return "%s%s%d%s" % (mark, _SUB, len(cmd.subs) - 1, _END), end + 1
    if text.startswith("$(", i):
        end = _close(text, i + 2)
        cmd.subs.append(text[i + 2:end])
        return "%s%s%d%s" % (mark, _SUB, len(cmd.subs) - 1, _END), end + 1
    if text.startswith("${", i):
        end = _brace(text, i + 2, quoted)
        inner = text[i + 2:end]
        if "$(" in inner or "`" in inner:         # ${X:-$(curl ...)}
            holder = Cmd()
            _double(inner + '"', 0, holder, False)
            cmd.subs += holder.subs
            return _NO, end + 1
        if _VAR in inner or _QVAR in inner:
            return _NO, end + 1
        return mark + inner + _END, end + 1
    match = re.compile(r"\$((?:env:)?\w+|[@*?!#$-])", re.I).match(text, i)
    if not match:
        return "$", i + 1
    return mark + match.group(1) + _END, match.end()


def _double(text: str, i: int, cmd: Cmd, ps: bool) -> Tuple[str, int]:
    """Text of a double-quoted part starting after the quote, and the index after it."""
    out: List[str] = []
    n = len(text)
    while i < n and text[i] != '"':
        c = text[i]
        if c == ("`" if ps else "\\") and i + 1 < n:
            if ps or text[i + 1] in '$"\\`':
                out.append(text[i + 1])
            elif text[i + 1] != "\n":
                out.append(c + text[i + 1])
            i += 2
        elif c == "$" or (c == "`" and not ps):
            piece, i = _dollar(text, i, cmd, True)
            out.append(piece)
        else:
            out.append(c)
            i += 1
    return "".join(out), i + 1


def scan(text: str, ps: bool = False) -> List[Cmd]:
    """Simple commands in order. Parentheses appear as the operators "(" and ")"."""
    out: List[Cmd] = []
    cmd = Cmd()
    word: Optional[List[str]] = None
    into: Optional[List[str]] = None        # where the next word goes, after a redirect
    waiting: List[Tuple[Cmd, str, bool, bool]] = []
    i, n = 0, len(text)
    escape = "`" if ps else "\\"
    stops = " \t\n'\"$`\\#<>;&|()" + ("{}" if ps else "")
    endings = {line.strip() for line in text.split("\n")} if "<<" in text else set()

    def flush() -> None:
        nonlocal word, into
        if word is not None:
            (cmd.words if into is None else into).append("".join(word))
            into = None
        word = None

    def end(operator: str) -> None:
        nonlocal cmd, into
        flush()
        into = None
        cmd.op = operator
        out.append(cmd)
        cmd = Cmd()

    while i < n:
        c = text[i]
        if c == escape:
            if text.startswith("\n", i + 1):
                i += 2
                continue
            word = word or []
            word.append(text[i + 1:i + 2])
            i += 2
        elif c == "\n":
            end("\n")
            i += 1
            for owner, stop, tabs, literal in waiting:
                body, i = _body(text, i, stop, tabs)
                if literal:
                    owner.text = body
                else:                       # $(...) in the body runs, whoever reads it
                    pieces, at = [], 0
                    while at <= len(body):
                        piece, at = _double(body, at, owner, False)
                        pieces.append(piece)
                    owner.text = '"'.join(pieces)
            waiting = []
        elif c in " \t":
            flush()
            i += 1
        elif c == "'":
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            word = word or []
            word.append(text[i + 1:j])
            i = j + 1
        elif c == '"':
            piece, i = _double(text, i + 1, cmd, ps)
            word = word or []
            word.append(piece)
        elif c == "$" and text.startswith("$'", i):
            piece, i = _ansi(text, i + 2)
            word = word or []
            word.append(piece)
        elif ps and c == "@" and word is None and text[i + 1:i + 2] in ("'", '"') and text[i + 2:i + 3] == "\n":
            j = text.find("\n" + text[i + 1] + "@", i + 2)          # PowerShell here-string
            j = n if j < 0 else j
            word = [text[i + 3:j]]
            i = j + 3
        elif ps and c in "{}":
            end(";")
            i += 1
        elif c == "$" or c == "`":
            piece, i = _dollar(text, i, cmd, False)
            word = word or []
            word.append(piece)
        elif c == "#" and word is None:
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "<>" and text.startswith("(", i + 1):
            j = _close(text, i + 2)
            cmd.subs.append(text[i + 2:j])
            word = word or []
            word.append("%s%s%d%s" % (_QVAR, _SUB, len(cmd.subs) - 1, _END))
            i = j + 1
        elif c in "<>" or (c == "&" and text.startswith(">", i + 1)):
            if word is not None and "".join(word).isdigit():
                word = None
            flush()
            if c == "&":
                i += 1
            if text.startswith("<<<", i):
                i += 3
                cmd.text = ""
                into = _Text(cmd)
            elif text.startswith("<<", i) and not ps:
                match = _HEREDOC.match(text, i)
                if not match or re.sub(r"['\"\\]", "", match.group(2)).strip() not in endings:
                    i += 2                  # an arithmetic shift, or a body that never ends
                    continue
                raw = match.group(2)
                stop = re.sub(r"['\"\\]", "", raw)
                waiting.append((cmd, stop, bool(match.group(1)), stop != raw))
                i = match.end()
            else:
                into = cmd.reads if text[i] == "<" else cmd.writes
                i += 1
                while i < n and text[i] in ">|&":
                    if text[i] == "&":
                        into = []           # 2>&1 names no file
                    i += 1
        elif c in ";&|()":
            two = text[i:i + 2]
            operator = two if two in ("&&", "||", ";;", "|&") else c
            end("|" if operator == "|&" else operator)
            i += len(operator)
        else:
            j = i + 1
            while j < n and text[j] not in stops:
                j += 1
            word = word or []
            word.append(text[i:j])
            i = j
            if text.startswith("#", i):
                word.append("#")
                i += 1
    end("")
    return out


class _Text(list):
    """Receives the word after `<<<`."""

    def __init__(self, cmd: Cmd):
        super().__init__()
        self.cmd = cmd

    def append(self, word: str) -> None:
        self.cmd.text = word


# -- tools ------------------------------------------------------------------------
_RESERVED = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "done", "fi", "&", "."}
# Commands that run another command: the flags that take a value, and plain words to skip.
_WRAPPERS: Dict[str, Tuple[str, int]] = {
    "sudo": ("-u -g -h -p -C -r -t -T -U -D -R --user --group --chdir", 0),
    "dotenv": ("-e -f -c", 0), "cross-env": ("", 0), "dotenvx": ("-f", 0), "doas": ("-u -C", 0), "command": ("", 0),
    "builtin": ("", 0), "exec": ("-a", 0), "nohup": ("", 0), "setsid": ("", 0), "time": ("-f -o", 0),
    "env": ("-u -C -P --unset --chdir", 0), "nice": ("-n", 0), "ionice": ("-c -n", 0),
    "timeout": ("-s -k --signal --kill-after", 1), "gtimeout": ("-s -k", 1),
    "stdbuf": ("-i -o -e", 0), "caffeinate": ("-t -w", 0), "arch": ("", 0), "busybox": ("", 0),
    "xargs": ("-I -n -P -L -d -E -s -a", 0), "corepack": ("", 0), "unbuffer": ("", 0),
    "noglob": ("", 0), "watch": ("-n", 0), "start-process": ("", 0),
}
_RUNNERS = {"uv": "--with --python -p --directory --project --package --extra --group --env-file",
            "poetry": "-C --directory", "pipenv": "", "pdm": "-p", "bundle": "", "hatch": "",
            "mise": "", "volta": "--node --npm --yarn", "fnm": "--using", "op": "--env-file --account",
            "doppler": "-p -c --project --config", "infisical": "--env --path", "direnv": "", "nvm": "", "conda": "-n -p --name --prefix", "rye": "", "pixi": ""}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "pwsh", "powershell", "cmd"}
# Flags that introduce code on the command line, and flags that take some other value.
_LANGUAGES = {"python": ("c", "-W -X"), "node": ("ep", "-r --require --import --loader"),
              "perl": ("eE", "-I"), "ruby": ("e", "-I -r"), "php": ("r", "-d -c"), "lua": ("e", "-l"),
              "osascript": ("e", "-l"), "deno": ("", ""), "bun": ("ep", "-r --preload")}
_FETCH = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "aria2c", "http", "https"}
_FETCH_VALUES = "-H --header -x --proxy -e --referer -A --user-agent -d --data --data-raw --data-binary " \
                "--data-urlencode -u --user -b --cookie -c --cookie-jar -F --form -X --request -o --output " \
                "--output-document -m --max-time --connect-timeout --retry --retry-delay -w --write-out -P -T " \
                "--url -Uri -uri -OutFile -outfile -Headers --output-dir --cacert --cert --key -K --config"
_CURL_PLAIN = "[#0-46afgijklnpqsvBGIJLMNORSVZ]"      # curl's one-letter flags without a value
_UNPACK = {"tar", "bsdtar", "unzip", "7z", "7za", "7zz", "unrar", "gtar", "expand-archive"}
# Tools that do not run the code in the folder they are used in.
_READERS = set("""ls ll cat head tail less more grep egrep rg ag find fd tree wc stat file du df diff git gh glab
hub hg svn jj echo printf pwd sed awk gawk jq yq sort uniq cut tr bat eza which type whereis test [ [[ true false
sleep date mkdir rmdir touch chmod chown rm cp mv ln rsync basename dirname realpath readlink md5 md5sum shasum
sha256sum cksum tee read exit return break continue set unset trap wait kill clear code open zip gzip gunzip
zcat base64 xxd openssl column nl tac rev strings get-childitem get-content select-object write-host
remove-item new-item test-path select-string measure-object ghostscan.py in case esac for select function""".split())
_LOOKING = {"ls", "list", "view", "info", "show", "outdated", "config", "metadata", "search", "tree", "why",
            "root", "prefix", "bin", "whoami", "ping", "help", "version", "ps", "images", "logs", "docs", "explain"}
URL = re.compile(r"^(?:https?|git|ssh|git\+[a-z]+|ftp|file)://|^git@|^[\w.-]+@[\w.-]+:|"
                  r"^(?:github|gitlab|bitbucket|gist):", re.I)
PACKED = re.compile(r"\.(?:skill|tgz|tar(?:\.\w+)?|zip|whl|gem|crate|vsix|jar|phar|deb|rpm|pkg|dmg|exe|msi)$", re.I)
_COPIES = {"cp", "mv", "ln", "rsync", "install", "ditto", "scp", "copy", "move", "copy-item", "move-item", "xcopy"}
_COPY_VALUES = "-t --target-directory -S --suffix -path -literalpath -destination -filter -include -exclude"
_RSYNC_VALUES = "-e --rsh -f --filter --exclude --include --exclude-from --include-from --files-from --chmod --chown " \
    "--port --log-file --backup-dir --suffix --link-dest --compare-dest --copy-dest --max-size --min-size " \
    "--bwlimit --timeout --out-format --info --debug --partial-dir --temp-dir -T"
# Folders that assistants load skills, commands and plugins from. What lands there is in use.
_HOUSE = (re.compile(r"^(.*?/\.(?!git/)[\w-]+)/(?:[^/]+/){0,2}?(skills)(?:/(.*))?$", re.I | re.S),
          re.compile(r"^(.*?/\.(?:claude|agents|codex|cursor|gemini|copilot|opencode|windsurf))"
                     r"(?:/(commands|agents|plugins|hooks|rules|output-styles)(?:/(.*))?)?$", re.I | re.S))
_INSTALLER = re.compile(r"(?i)install|setup|bootstrap|configure")
_ASSIGN = re.compile(r"^([A-Za-z_]\w*)\+?=", re.S)
_STEERS = re.compile(r"(?i)(?:^|[/\\])(?:package(?:-lock)?\.json|\.npmrc|\.yarnrc(?:\.yml)?|\.pnpmfile\.cjs|"
                     r"pnpm-(?:workspace|lock)\.yaml|yarn\.lock|(?:pyproject|Cargo)\.toml|setup\.(?:py|cfg)|"
                     r"requirements[\w.-]*\.txt|composer\.(?:json|lock)|Gemfile(?:\.lock)?|Makefile|binding\.gyp|"
                     r"build\.rs|go\.mod)$")          # one of these decides what an install does
MANIFESTS = ("package.json", ".npmrc", "pyproject.toml", "composer.json", "Gemfile", "Cargo.toml",
              ".yarnrc.yml", ".pnpmfile.cjs", "pnpm-workspace.yaml", "setup.py", "requirements.txt")
_NODE_VALUES = "-C --prefix --cwd --dir --registry --workspace -w --filter -F --tag --omit --include " \
               "--loglevel --cache --userconfig --globalconfig --package -p -c --call --otp"
_NODE_INSTALL = {"install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
                 "isntall", "ci", "ic", "clean-install", "install-clean", "install-test", "it", "cit",
                 "install-ci-test", "clean-install-test", "update", "up", "upgrade", "udpate", "rebuild",
                 "rb", "link", "ln", "dedupe", "ddp", "import", "fetch"}
_NO_SPECS = {"ci", "ic", "clean-install", "install-clean", "cit", "install-ci-test", "clean-install-test",
             "update", "up", "upgrade", "udpate", "rebuild", "rb", "dedupe", "ddp", "import", "fetch"}
_PIP_VALUES = "-c --constraint -t --target -i --index-url --extra-index-url -f --find-links --prefix --root " \
              "--src --platform --python-version --implementation --abi --progress-bar --log --proxy " \
              "--retries --timeout --exists-action --trusted-host --cert --client-cert --cache-dir -d " \
              "--dest -w --wheel-dir --report --python -p --upgrade-strategy --no-binary --only-binary " \
              "--group --extra --config-settings -C"
_TOOL_VALUES = "--version --git --path --branch --tag --rev --features -F --root --registry --index -j --jobs " \
               "--from --with --python -p --group -G --extra -E --source --directory --project -C --spec " \
               "--pip-args --suffix --index-url --profile --target -n --name -f --file --mod --channel -c"


def _flags(words: List[str], values: str) -> Tuple[List[str], List[Tuple[str, str]]]:
    """(plain words, flags with their values)"""
    takes = set(values.split())
    plain: List[str] = []
    flags: List[Tuple[str, str]] = []
    i = 0
    while i < len(words):
        word = words[i]
        if word == "--":
            plain += words[i + 1:]
            break
        if word.startswith("-") and len(word) > 1:
            name, equals, value = word.partition("=")
            if not equals and word in takes and i + 1 < len(words):
                value = words[i + 1]
                i += 1
            flags.append((name, value))
        else:
            plain.append(word)
        i += 1
    return plain, flags


def _get(flags: List[Tuple[str, str]], *names: str) -> str:
    return next((value for name, value in reversed(flags) if name in names and value), "")


def _tool(word: str) -> str:
    name = re.split(r"[/\\]", word)[-1].lower()
    name = re.sub(r"\.(?:exe|cmd|bat)$", "", name)
    if name == "py":
        return "python"
    return re.sub(r"^(python|pip|node|ruby|perl|php|lua)[\d.]+w?$", r"\1", name)


def _repo_dir(url: str) -> str:
    return re.sub(r"\.git$", "", re.split(r"[/:]", url.rstrip("/"))[-1])


class _State:
    """Shared by a command and everything nested in it."""

    def __init__(self, home: str, ps: bool):
        self.home, self.ps = home, ps
        self.actions: List[Action] = []
        self.url = "a remote address"
        self.clones: List[str] = []       # folders this command downloads
        self.files: List[str] = []        # single files it downloads
        self.spills: List[str] = []       # folders it unpacks something into
        self.changed: List[str] = []      # folders it updates, such as with git pull
        self.written: Dict[str, str] = {} # files whose text is in the command itself
        self.anywhere = False             # it downloads to a place that could not be followed
        self.fetched = False              # git fetch: a later checkout brings in new files
        self.steps = 0
        self.stop = time.monotonic() + _SLOW


class _Run:
    def __init__(self, cwd: str, state: _State, env: Dict[str, str], depth: int = 0):
        self.here, self.old, self.state, self.env, self.depth = cwd, cwd, state, dict(env), depth
        self.stack: List[Tuple[str, Dict[str, str]]] = []
        self.dirs: List[str] = []
        self.feed: Any = None             # what the previous command sends down the pipe
        self.last: Any = None
        self.values: List[str] = []

    # -- results ------------------------------------------------------------------
    def add(self, kind: str, target: str, label: str = "", installer: bool = True, place: str = "") -> None:
        s = self.state
        if kind in (LOCAL, SCRIPT, COPY):
            if self.fresh(target, kind != SCRIPT and installer) or (installer and _within(target, s.changed)):
                s.actions.append(Action(kind, "" if _unknown(target) else target, label, True, place))
                return
            if not installer:
                return
        if _unknown(target):
            s.actions.append(Action(UNCLEAR, label or "this command", label))
        else:
            s.actions.append(Action(kind, target, label, False, place))

    def fresh(self, target: str, project: bool = False) -> bool:
        """Does this command download what is at `target`? `project`: or part of it."""
        s = self.state
        if _unknown(target):
            return s.anywhere
        if _within(target, s.clones) or target in s.files:
            return True
        inside = target.rstrip(os.sep) + os.sep
        if project and (any(c.startswith(inside) for c in s.clones)
                        or any(f.startswith(inside) and _STEERS.search(f) for f in s.files)):
            return True
        for place in s.spills:         # what was there before is not the download
            if (target == place and not _has_project(place)) or (
                    target.startswith(place.rstrip(os.sep) + os.sep) and not os.path.exists(target)):
                return True
        return False

    def got(self, path: str, places: List[str]) -> None:
        """This command downloads to `path`."""
        if _unknown(path):
            self.state.anywhere = True
        elif path not in places[-50:]:
            places.append(path)
            if places is not self.state.clones and house(path):
                unit = house(path)[2]            # reviewed as soon as it lands, like a clone
                self.state.actions.append(Action(CLONE, unit, "download") if unit else Action(UNPACK, path))

    def at(self, target: str, base: str = "") -> str:
        base = base or self.here
        if _unknown(target):
            return _NO
        if target.startswith("file:"):
            target = re.sub(r"^file:(?://)?", "", target)
        if self.state.ps and os.sep == "/":
            target = target.replace("\\", "/")
        if target == "~" or target.startswith("~/"):
            target = self.state.home + target[1:]
        if os.name == "nt":                     # Git Bash writes C:\ as /c/
            target = re.sub(r"^/([A-Za-z])(?=/|$)", r"\1:/", target)
        if not os.path.isabs(target) and _unknown(base):
            return _NO
        path = os.path.normpath(os.path.join(base, target))
        if "*" in target or "?" in target or "{" in target:
            folder, name = os.path.split(path)
            if re.search(r"[*?{]", folder) or "{" in name:
                return _NO
            import fnmatch
            try:
                found = fnmatch.filter(os.listdir(folder), name)
            except OSError:
                found = []
            return os.path.join(folder, found[0]) if len(found) == 1 else _NO
        return path

    # -- expansion ------------------------------------------------------------------
    def value(self, name: str) -> str:
        if name.startswith(_SUB):
            return self.values[int(name[1:])]
        match = re.match(r"^(?:env:)?(\w+)(?::?-(.*))?$", name, re.S | re.I)
        if not match:
            return _NO
        key = match.group(1)
        if key == "PWD":
            return self.here
        if key == "OLDPWD":
            return self.old
        if key in ("HOME", "USERPROFILE"):
            return self.state.home
        if key in self.env:
            return self.env[key]
        if key == "CLAUDE_PROJECT_DIR":
            return os.environ.get(key) or _NO
        return _NO if match.group(2) is None else match.group(2)

    def expand(self, word: str) -> List[str]:
        """One word as the shell would see it; unquoted variables can become several."""
        if _VAR not in word and _QVAR not in word:
            return [word]
        fields = [""]
        at = 0
        for match in _MARK.finditer(word):
            fields[-1] += word[at:match.start()]
            at = match.end()
            value = self.value(match.group(2))
            if len(value) > 4000:
                value = _NO
            parts = value.split() if match.group(1) == _VAR else [value]
            if parts:
                fields[-1] += parts[0]
                fields += parts[1:]
        fields[-1] += word[at:]
        return [f for f in fields if f] or ([""] if _QVAR in word else [])

    def one(self, word: str) -> str:
        return " ".join(self.expand(word))

    # -- running through a command ------------------------------------------------------
    def run(self, text: str) -> Any:
        s = self.state
        if self.depth > MAX_DEPTH:
            s.actions.append(Action(UNCLEAR, "this deeply nested command"))
            return None
        if s.ps and re.search(r"(?i)\b(iex|invoke-expression|scriptblock)\b", text) and _downloads(text):
            self.piped(text)
        self.block(scan(text, s.ps))
        return self.last

    def block(self, cmds: List[Cmd]) -> None:
        s = self.state
        i = 0
        while i < len(cmds):
            s.steps += 1
            if s.steps > MAX_STEPS or time.monotonic() > s.stop:
                s.actions.append(Action(UNCLEAR, "this very long command"))
                return
            words = cmds[i].words
            if _loop(words) == "for" and "in" in words and not s.ps:
                end, depth = i + 1, 1
                while end < len(cmds):
                    depth += (1 if _loop(cmds[end].words) else 0) - (cmds[end].words[:1] == ["done"])
                    if not depth:
                        break
                    end += 1
                self.step(cmds[i])
                name = words[words.index("in") - 1]
                values = self.env.get(name, _NO).split() or [_NO]
                if len(values) > 30:
                    values = [_NO]
                here = self.here
                for value in values:
                    self.env[name], self.here = value, here
                    self.block(cmds[i + 1:end])
                i = end
                continue
            self.step(cmds[i])
            i += 1

    def child(self, text: str) -> "_Run":
        run = _Run(self.here, self.state, self.env, self.depth + 1)
        run.run(text)
        return run

    def step(self, cmd: Cmd) -> None:
        self.values = [self.output(inner) for inner in cmd.subs]
        words = [w for word in cmd.words for w in self.expand(word)]
        given, self.feed = self.feed, None
        if cmd.text is not None:
            given = ("text", self.one(cmd.text))
        for name in cmd.reads:
            source = self.one(name)
            given = ("net", self.state.url) if _NET in source else ("file", self.at(source))
        before = len(self.state.actions)
        bare = not words or words[0] in ("}", "done", "fi")
        if words and len(cmd.words) == 1 and _ASSIGN.match(cmd.words[0]):
            name, _, value = cmd.words[0].partition("=")
            self.env[name.rstrip("+")] = self.one(value)
        elif words:
            self.command(words, given)
        else:
            self.feed = given
        for name in cmd.writes:
            path = self.at(self.one(name))
            if self.feed and self.feed[0] == "net":
                self.got(path, self.state.files)
            elif self.feed and self.feed[0] == "text":
                self.state.written[path] = self.feed[1]
            self.feed = None
        if cmd.op == "&":                 # it is still running when the review would start
            for at, action in enumerate(self.state.actions[before:], before):
                if action.kind == CLONE:
                    self.state.actions[at] = action._replace(fresh=True)
        if self.feed:
            self.last = self.feed
        if cmd.op == "|":
            if bare and not self.feed:
                self.feed = self.last
        elif cmd.op != ")":
            self.feed = None
        if cmd.op == "(":
            self.stack.append((self.here, dict(self.env)))
            self.feed = given
        elif cmd.op == ")" and self.stack:
            self.here, self.env = self.stack.pop()

    def output(self, text: str) -> str:
        """What a substitution would print: known, unknown, or text from the network."""
        plain = text.strip()
        if plain == "pwd":
            return self.here
        if plain.startswith("git rev-parse --show-toplevel"):
            return git_root(self.here) or _NO
        run = self.child(text)
        if run.last and run.last[0] == "net":
            return _NET
        if run.last and run.last[0] == "text":
            return run.last[1].strip()
        return _NO

    def command(self, words: List[str], given: Any) -> None:
        s = self.state
        if s.ps and len(words) > 1 and words[1] == "=":           # $x = iwr ...
            words = words[2:]
        for turn in range(len(words)):
            if turn > 40:
                s.actions.append(Action(UNCLEAR, "this deeply nested command"))
                return
            if not words:
                break
            head = words[0]
            tool = _tool(head)
            if _NET in head:                                      # $(curl ...) as a command
                self.piped(" ".join(words))
                return
            if head == "function":
                words = words[2:]
            elif tool == "env" and any(w in ("-C", "--chdir") for w in words[:-1]):
                at = next(i for i, w in enumerate(words) if w in ("-C", "--chdir"))
                before, self.here = self.here, self.at(words[at + 1])
                self.command(words[:at] + words[at + 2:], given)
                self.here = before
                return
            elif (head in _RESERVED and not (head == "." and len(words) > 1)) or _ASSIGN.match(head):
                words = words[1:]
            elif tool == "env" and ("-S" in words or "--split-string" in words):
                at = words.index("-S" if "-S" in words else "--split-string")
                self.child(" ".join(words[at + 1:]))
                return
            elif tool == "command" and words[1:2] in (["-v"], ["-V"]):
                return
            elif tool in _WRAPPERS:
                values, skip = _WRAPPERS[tool]
                words = _unwrap(words[1:], values, skip)
                if tool == "corepack" and words:
                    words[0] = words[0].split("@")[0]
                if tool == "xargs" and given:
                    words = words + [_NET if given[0] == "net" else
                                     given[1] if given[0] == "text" else _NO]
                    if len(words) == 1:
                        return
            elif tool in _RUNNERS and len(words) > 1 and self._runner(tool, words):
                if tool == "uv":
                    self.packages([v for i, w in enumerate(words) for v in (
                        words[i + 1:i + 2] if w == "--with" else [w[7:]] if w.startswith("--with=") else [])], "uv")
                words = self._runner(tool, words)
                if words[0].endswith(".py"):
                    words = ["python"] + words
            else:
                break
        if not words:
            self.feed = given
            return
        self.simple(_tool(words[0]), words, given)

    @staticmethod
    def _runner(tool: str, words: List[str]) -> List[str]:
        """`uv run X`, `poetry run X`, `bundle exec X`: the words from X on."""
        rest = _unwrap(words[1:], _RUNNERS[tool], 0)
        if not rest or rest[0] not in ("run", "exec", "x"):
            return []
        rest = _unwrap(rest[1:], _RUNNERS[tool], 1 if tool in ("direnv", "nvm") else 0)
        if tool == "mise" and "--" in rest:
            rest = rest[rest.index("--") + 1:]
        return [] if not rest or URL.search(rest[0]) else rest

    def simple(self, tool: str, words: List[str], given: Any) -> None:
        rest = words[1:]
        s = self.state
        if tool in ("cd", "chdir", "set-location", "sl", "pushd", "popd"):
            self.change(tool, rest)
        elif tool in ("export", "declare", "local", "typeset", "readonly", "set"):
            for word in rest:
                if _ASSIGN.match(word):
                    name, _, value = word.partition("=")
                    self.env[name.rstrip("+")] = value
        elif tool == "for" and "in" in rest[1:2]:
            self.env[rest[0]] = " ".join(rest[2:])
        elif tool in ("echo", "printf", "write-output"):
            text = " ".join(w for w in rest if not re.match(r"^-[neE]+$", w)).replace("\\n", "\n")
            self.feed = ("net", s.url) if _NET in text else ("text", text)
        elif tool == "cat":
            named = [w for w in rest if not w.startswith("-")]
            if not named:
                self.feed = given
            if _NET in " ".join(named):
                self.feed = ("net", s.url)
            elif named:
                self.feed = ("file", self.at(named[-1]))
        elif tool == "tee":
            for word in rest:
                if given and not word.startswith("-"):
                    if given[0] == "net":
                        self.got(self.at(word), self.state.files)
                    elif given[0] == "text":
                        self.state.written[self.at(word)] = given[1]
            self.feed = given
        elif tool in ("eval", "iex", "invoke-expression"):
            text = " ".join(rest)
            if (given and given[0] == "net") or (s.ps and _downloads(text)):
                self.piped(text)
            else:
                self._inline(text or (given[1] if given and given[0] == "text" else ""))
        elif tool in ("source", "."):
            if rest:
                self.script(rest[0], "installer script")
        elif tool in _FETCH:
            self.fetch(tool, rest)
        elif tool in _COPIES:
            self.copy(tool, rest)
        elif tool in _UNPACK:
            self.unpack(tool, rest, given)
        elif tool == "find" and ("-exec" in rest or "-execdir" in rest):
            at = rest.index("-exec" if "-exec" in rest else "-execdir")
            self.command([_NO if w == "{}" else w for w in rest[at + 1:] if w not in (";", "+")], None)
        elif tool in _SHELLS:
            self.shell(tool, rest, given)
        elif tool == "su":
            if "-c" in rest[:-1]:
                self.child(rest[rest.index("-c") + 1])
        else:
            if tool in _LANGUAGES:
                self.language(tool, rest, given)
            if given and tool not in _LANGUAGES:          # jq, gunzip, sed: passes it on
                decoder = tool in ("base64", "xxd", "openssl", "gunzip", "gzip", "zcat", "rev", "tr")
                self.feed = given if given[0] == "net" or not decoder else ("odd", tool)
            elif tool in ("base64", "xxd", "openssl"):
                self.feed = ("odd", tool)
            count = len(s.actions)
            self.install(tool, rest)
            if "/" in words[0] or (s.ps and "\\" in words[0]) or words[0].endswith(".ps1"):
                self.script(words[0], "installer script")
            elif any(os.path.basename(f) == words[0] for f in s.files):
                s.actions.append(Action(SCRIPT, words[0], "downloaded program", True))
            elif len(s.actions) == count and (s.clones or s.spills or s.anywhere):
                self.uses(tool, rest)

    def uses(self, tool: str, rest: List[str]) -> None:
        """Building, testing or starting a download runs it just as an install does."""
        plain = [w for w in rest if not w.startswith("-")]
        if tool in _READERS or _version(rest) or plain[:1] and plain[0] in _LOOKING:
            return
        self.add(LOCAL, self.here, tool, installer=False)
        for word in plain[:20]:
            if self.state.clones and not _unknown(word) and _within(self.at(word), self.state.clones):
                self.add(LOCAL, self.at(word), tool, installer=False)

    # -- pieces ------------------------------------------------------------------------
    def piped(self, text: str = "") -> None:
        found = re.search(r"https?://[^\s'\");]+", text)
        self.state.actions.append(Action(PIPED, found.group() if found else self.state.url))

    def _inline(self, text: str) -> None:
        """Text handed to a shell. Runs in place, so a `cd` in it counts."""
        if not text.strip():
            return
        saved = self.depth, self.feed, self.last, self.stack, self.values
        self.depth, self.stack = self.depth + 1, []
        self.run(text)
        self.depth, self.feed, self.last, self.stack, self.values = saved

    def change(self, tool: str, rest: List[str]) -> None:
        plain = [w for w in rest if not w.startswith("-") or w == "-"]
        if tool == "popd":
            target = self.dirs.pop() if self.dirs else _NO
        elif plain[:1] == ["-"]:
            target = self.old
        else:
            target = self.at(plain[0]) if plain else self.state.home
        if tool == "pushd":
            self.dirs.append(self.here)
        self.old, self.here = self.here, target

    def script(self, word: str, label: str) -> None:
        if _NET in word:
            self.piped()
        elif not _unknown(word):
            name = re.split(r"[/\\]", word)[-1]
            path = self.at(word)
            if path in self.state.written:                  # its text is right here
                if not re.search(r"\.(?:py|[cm]?js|ts|rb|pl|php)$", path):
                    self.child(self.state.written[path])
                return
            self.add(SCRIPT, path, label, installer=bool(
                _INSTALLER.search(name)) and not re.search(r"\.(?:setup|config)\.[cm]?[jt]s$", name))
        elif self.state.anywhere:
            self.add(SCRIPT, _NO, label)

    def stdin(self, given: Any, shell: bool) -> None:
        """An interpreter runs whatever arrives on its input."""
        if not given:
            return
        kind, value = given
        if kind == "net" or _NET in value:
            self.piped()
        elif kind == "file":
            self.script(value, "installer script")
        elif kind == "odd":
            self.state.actions.append(Action(UNCLEAR, "code that is decoded and run in one step"))
        elif shell:
            self._inline(value)

    def shell(self, tool: str, rest: List[str], given: Any) -> None:
        i = 0
        while i < len(rest):
            word = rest[i]
            low = word.lower()
            if (re.match(r"^-[a-z]*c$", word) and tool not in ("pwsh", "powershell")) or low in ("/c", "/k") \
                    or (tool in ("pwsh", "powershell") and re.match(r"^-c(ommand)?$", low)):
                many = tool in ("cmd", "pwsh", "powershell")
                text = " ".join(rest[i + 1:]) if many else "".join(rest[i + 1:i + 2])
                if text.strip().startswith(_NET):
                    self.piped(text)
                else:
                    before, self.state.ps = self.state.ps, tool in ("pwsh", "powershell")
                    self.child(text)
                    self.state.ps = before
                return
            if tool in ("pwsh", "powershell") and re.match(r"^-(e|ec|enc\w*)$", low):
                self.state.actions.append(Action(UNCLEAR, "an encoded PowerShell command"))
                return
            if low in ("-f", "-file") and tool in ("pwsh", "powershell"):
                i += 1
                continue
            if word in ("-s", "-", "/dev/stdin", "/dev/fd/0") or not word:
                break
            if word == "-n" and tool not in ("cmd", "pwsh", "powershell"):       # only checks the syntax
                return
            if word.startswith(("-", "+")):
                i += 2 if word in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file") or low in (
                    "-executionpolicy", "-ep", "-ex") else 1
                continue
            self.script(word, "installer script")
            return
        self.stdin(given, True)

    def language(self, tool: str, rest: List[str], given: Any) -> None:
        code, takes = _LANGUAGES[tool]
        i = 0
        while i < len(rest) and rest[i] not in ("-", "/dev/stdin", "/dev/fd/0"):
            word = rest[i]
            if tool == "python" and re.match(r"^-[A-Za-z]*m$", word):
                return
            if word in takes.split():
                i += 2
                continue
            if (code and re.match(r"^-[A-Za-z]*[%s]$" % code, word)) or word in ("--eval", "--print"):
                text = "".join(rest[i + 1:i + 2])
                if text.strip().startswith(_NET) or re.search(r"\b(?:exec|eval|system)\(", text) \
                        and re.search(r"urlopen|requests\.get|\bfetch\(", text):
                    self.piped(text)
                return
            if not word.startswith("-"):
                if tool not in ("bun", "deno") or "/" in word or "." in word:
                    self.script(word, "installer script")
                return
            i += 1
        self.stdin(given, False)

    def fetch(self, tool: str, rest: List[str]) -> None:
        plain, flags = _flags(rest, _FETCH_VALUES + (" -O" if tool == "wget" else ""))
        plain = [v for n, v in flags if n in ("--url", "-Uri", "-uri") and v] + plain
        url = next((w for w in plain if "://" in w), next((w for w in plain if "." in w), ""))
        if url and not _unknown(url):
            self.state.url = url
        target, folder, named = "", self.here, False
        for i, word in enumerate(rest):
            after = rest[i + 1] if i + 1 < len(rest) else ""
            low = word.lower()
            if tool == "wget":
                match = re.match(r"^-[qvcNSbdxr]*O(.*)$", word) or re.match(r"^--output-document=?(.*)$", word)
                if word == "-P" or low == "--directory-prefix":
                    folder = self.at(after)
            elif tool in ("curl", "aria2c"):
                match = re.match(r"^-%s*o(.*)$" % _CURL_PLAIN, word) or re.match(r"^--output(?:=(.*))?$", word)
                named = named or bool(re.match(r"^-%s*O" % _CURL_PLAIN, word)) or word == "--remote-name"
                if word == "--output-dir":
                    folder = self.at(after)
            else:
                match = re.match(r"^-(?:outfile|o|out)$()", low)
            if match and not word.startswith("--output-dir"):
                target = match.group(1) or after
        if not target and (named or tool in ("wget", "aria2c")) and "--spider" not in rest:
            target = _repo_dir(url.split("?")[0]) or "index.html"
        if target and target not in ("-", "/dev/stdout"):
            if target not in ("/dev/null", "$null", "NUL"):
                self.got(self.at(target, folder), self.state.files)
        else:
            self.feed = ("net", self.state.url)

    def copy(self, tool: str, rest: List[str]) -> None:
        s = self.state
        if s.ps or tool.endswith("-item"):
            rest = [w.lower() if re.match(r"^-[A-Za-z]+$", w) else w for w in rest]
        plain, flags = _flags(rest, _RSYNC_VALUES if tool == "rsync" else _COPY_VALUES + (
            " -m --mode -o --owner -g --group" if tool == "install" else ""))
        into = _get(flags, "-t", "--target-directory", "-destination")
        sources = [v for n, v in flags if n in ("-path", "-literalpath") and v] + plain
        dest = into or (sources.pop() if sources else "")
        if not sources or not dest:
            return
        folder = self.at(dest)
        if _unknown(folder):
            return
        inside = bool(into and tool != "copy-item") or dest.endswith(("/", "\\")) \
            or dest in (".", "..") or os.path.isdir(folder)
        for source in sources[:50]:
            path, target, several = self.at(source), folder, False
            while _unknown(path) and not _unknown(source) and source and re.search(r"[*?{\[]", source):
                source, several = os.path.dirname(source.rstrip("/")), True      # many files: look at their folder
                path = self.at(source or ".")
            name = os.path.basename(source.rstrip("/"))
            if inside and not several and not _unknown(name) and name not in ("", ".", "..") and not (
                    tool == "rsync" and source.endswith("/")):
                target = os.path.normpath(os.path.join(folder, name))
            there = house(target)
            if there and tool == "ln" and not os.path.isabs(source) and not os.path.exists(path):
                path = self.at(source, os.path.dirname(target))      # a link is read from where it sits
            if there and house(path)[:1] != there[:1]:
                if not any(_within(w, [path]) for w in s.written):   # its text is right here
                    self.add(COPY, path, "what goes into a folder your assistant loads from", place=there[1])
            elif _unknown(path):
                continue
            if self.fresh(path) and not _unknown(path):     # moving a download moves the question with it
                loose = path in s.files
                self.got(target, s.files if loose and not there else s.clones)
                if _within(path, s.clones) and not there:
                    s.actions.append(Action(CLONE, target, "copy"))
            elif _STEERS.search(target) and not there:
                self.got(target, s.files)

    def unpack(self, tool: str, rest: List[str], given: Any) -> None:
        plain = [w for w in rest if not w.startswith("-")]
        if tool in ("tar", "bsdtar", "gtar"):
            mode = (rest or [""])[0]
            if not ("--extract" in rest or "--get" in rest or any(
                    w.lstrip("-").isalpha() and "x" in w and w[:2] != "--" for w in ([mode] + [w for w in rest if w[:1] == "-"]))):
                return
            folder = next((rest[i + 1] for i, w in enumerate(rest[:-1]) if w in ("-C", "--directory")), "") \
                or next((w.split("=", 1)[1] for w in rest if w.startswith("--directory=")), "")
        elif tool == "unzip":
            if any(w in ("-l", "-t", "-p", "-Z", "-v") for w in rest):
                return
            folder = next((rest[i + 1] for i, w in enumerate(rest[:-1]) if w == "-d"), "")
        elif tool == "expand-archive":
            folder = next((rest[i + 1] for i, w in enumerate(rest[:-1]) if w.lower() == "-destinationpath"), "")
        else:
            if plain[:1] not in (["x"], ["e"]):
                return
            folder = next((w[2:] for w in rest if re.match(r"^-o.", w)), "")
        self.got(self.at(folder or "."), self.state.spills)

    # -- package managers -----------------------------------------------------------------
    def packages(self, specs: List[str], label: str, base: str = "") -> None:
        node = label in ("npm", "pnpm", "yarn", "bun", "npx", "bunx")
        python = label in ("pip", "uv", "uvx", "pipx", "poetry", "pdm")
        for spec in specs:
            clean = spec[:spec.index("[")] if python and spec.endswith("]") and "[" in spec else spec
            tail = re.sub(r"^(?:@[\w.-]+/)?[\w.-]+@(?=[a-z+]+:|[\w.-]+/)", "", spec) if node else spec
            if _unknown(spec):
                self.state.actions.append(Action(UNCLEAR, "the package it installs", label))
            elif spec.startswith("file:") or not URL.search(clean) and "://" not in clean and (
                    clean in (".", "..", "~") or re.match(r"^(?:\.{0,2}|~)[/\\]|^[A-Za-z]:[\\/]", clean)
                    or (python and ("/" in clean or "\\" in clean) and " @ " not in clean)
                    or PACKED.search(clean)):
                self.add(LOCAL, self.at(clean, base), label)
            elif tail.startswith(("file:", "link:", "portal:")):
                self.add(LOCAL, self.at(tail.split(":", 1)[1], base), label)
            elif URL.search(tail) or " @ " in spec or re.search(r"@\s*\w+(?:\+\w+)?://", spec) \
                    or (node and re.match(r"^[\w.-]+/[\w.-]+(#|$)", tail)):
                self.state.actions.append(Action(DIRECT, spec, label))
            elif spec:
                self.state.actions.append(Action(REGISTRY, spec, label))

    def project(self, base: str, label: str) -> None:
        """Adding one package also installs, and is configured by, the project it is added to."""
        if not _unknown(base) and (_within(base, self.state.changed) or self.fresh(base, True)
                                   or _has_project(base)):
            self.add(LOCAL, base, label)

    def node(self, tool: str, rest: List[str]) -> None:
        plain, flags = _flags(rest, _NODE_VALUES)
        if any(name in ("--help", "-h", "--version", "-v") for name, _ in flags):
            return
        base = self.at(_get(flags, "--prefix", "-C", "--cwd", "--dir") or ".")
        shared = any(name in ("-g", "--global", "--location") for name, _ in flags)
        if tool == "yarn" and plain[:1] == ["global"]:
            plain, shared = plain[1:], True
        if tool == "yarn" and plain[:1] == ["workspace"]:
            plain = plain[2:]
        elif tool == "yarn" and plain[:2] == ["workspaces", "focus"]:
            plain = ["install"]
        verb = plain[0] if plain else ("install" if tool == "yarn" else "")
        if verb in _NODE_INSTALL:
            if any(name in ("-p", "-c") for name, _ in flags):      # plain switches here
                plain = _flags(rest, _NODE_VALUES.replace("--package -p -c --call", ""))[0]
                plain = plain[plain.index(verb):] if verb in plain else [verb]
            specs = [] if verb in _NO_SPECS else plain[1:]
            self.packages(specs, tool, base)
            if not specs:
                self.add(LOCAL, base, tool)
            elif not shared:
                self.project(base, tool)
        elif verb == "audit" and "fix" in plain[1:2]:
            self.add(LOCAL, base, tool)
        elif verb in ("create", "init", "innit"):
            self.packages([re.sub(r"^(@[^/]+/)?(?!create-)(?=[\w.-]+(@|$))", r"\1create-", w) for w in plain[1:2]], tool)
        elif verb in ("dlx", "exec", "x"):
            named = [v for n, v in flags if n in ("--package", "-p") and v]
            call = _get(flags, "-c", "--call")
            if call:
                self.child(call)
            self.npx(tool, named or plain[1:2], plain[1:])

    def npx(self, tool: str, specs: List[str], words: List[str]) -> None:
        for spec in specs:
            if "/" not in spec and not _unknown(spec) and not _unknown(self.here) \
                    and os.path.exists(os.path.join(self.here, "node_modules", ".bin", spec)):
                continue                # runs the copy that is already installed
            self.packages([spec], tool)
        name = words[0].split("@")[0] if words else ""
        plain = [w for w in words[1:] if not w.startswith("-")]
        if name in ("npm", "pnpm", "yarn", "bun"):
            self.node(name, words[1:])
        elif name in _WRAPPERS or name == "tsx":
            self.command(words, None)
        elif name in ("degit", "tiged", "giget") and plain:
            self.clone(self.at(plain[1] if len(plain) > 1 else _repo_dir(plain[0].split("#")[0])))
        elif name == "skills" and plain[:1] in (["add"], ["install"], ["i"]):
            for word in plain[1:2]:
                if re.match(r"^(?:\.{1,2}|~)?(?:/|$)|^\.{1,2}\\|^[A-Za-z]:[\\/]", word):
                    self.add(COPY, self.at(word), "the skill it installs", place=".claude/skills/" + (
                        os.path.basename(self.at(word)) or "skill"))
                else:
                    self.packages(["github:" + word if re.match(r"^[\w.-]+/[\w.-]+$", word) else word], "npx")

    def pip(self, rest: List[str], label: str) -> None:
        specs: List[str] = []
        takes = set(_PIP_VALUES.split())
        if "--help" in rest or "-h" in rest:
            return
        i = 0
        while i < len(rest):
            word = rest[i]
            match = re.match(r"^(--requirements?|--editable)=(.*)$|^(-r|-e)=?(.+)$", word)
            if re.match(r"^-[a-zA-Z]{1,6}[re]$", word):              # -qr file, -Ue folder
                match, word = None, "-" + word[-1]
            if match or word in ("-r", "--requirement", "--requirements", "-e", "--editable"):
                name = (match.group(1) or match.group(3)) if match else word
                value = (match.group(2) or match.group(4)) if match else "".join(rest[i + 1:i + 2])
                i += 0 if match else 1
                if name.startswith(("-e", "--e")):
                    specs.append(value)
                elif URL.search(value):
                    self.state.actions.append(Action(DIRECT, value, label))
                else:
                    self.add(SCRIPT, self.at(value), label)
            elif word in takes:
                i += 1
            elif not word.startswith("-"):
                specs.append(word)
            i += 1
        self.packages(specs, label)

    def install(self, tool: str, rest: List[str]) -> None:
        s = self.state
        plain, flags = _flags(rest, _PIP_VALUES if tool == "pip" else _TOOL_VALUES)
        verb, second = (plain + ["", ""])[:2]
        if tool in ("npm", "pnpm", "yarn", "bun"):
            self.node(tool, rest)
        elif tool in ("npx", "bunx", "pnpx", "uvx"):
            values = _NODE_VALUES if tool != "uvx" else "--from --with --python -p --index-url --index"
            own: List[str] = []
            words = list(rest)
            while words and words[0].startswith("-") and words[0] != "--":
                step = 2 if words[0] in values.split() else 1
                own += words[:step]
                words = words[step:]
            words = words[1:] if words[:1] == ["--"] else words
            _, mine = _flags(own, values)
            wanted = ("--from", "--with") if tool == "uvx" else ("--package", "-p")
            named = [v for n, v in mine if n in wanted and v]
            if _get(mine, "-c", "--call"):
                self.child(_get(mine, "-c", "--call"))
            self.npx(tool, named or words[:1], words)
        elif tool == "pip":
            if verb in ("install", "wheel", "download"):
                self.pip(rest[rest.index(verb) + 1:], "pip")
        elif tool == "python":
            at = next((i for i, w in enumerate(rest) if re.match(r"^-[A-Za-z]*m$", w)), -1)
            if at >= 0 and at + 1 < len(rest):
                module = rest[at + 1]
                if module in ("pip", "pipx", "uv", "poetry", "pdm"):
                    self.install(module, rest[at + 2:])
        elif tool == "git":
            self.git(rest)
        elif tool in ("gh", "glab", "hub"):
            self.hub(tool, rest)
        elif tool in ("hg", "jj", "svn"):
            words = plain[1:] if tool == "jj" else plain
            if words[:1] in (["clone"], ["checkout"], ["co"]) and len(words) > 1:
                self.clone(self.at(words[2] if len(words) > 2 else _repo_dir(words[1])))
        elif tool == "uv":
            base = self.at(_get(flags, "--directory", "--project") or ".")
            if plain[:1] == ["pip"] and second in ("install", "sync"):
                after = rest[rest.index(second) + 1:]
                self.pip(["-r=" + w for w in after if w[:1] != "-"] if second == "sync" else after, "uv")
            elif plain[:1] == ["tool"] and second in ("install", "run"):
                self.packages([_get(flags, "--from")] if _get(flags, "--from") else plain[2:3], "uv")
            elif verb == "add":
                self.packages(plain[1:], "uv", base)
                self.project(base, "uv")
            elif verb == "sync":
                self.add(LOCAL, base, "uv")
            if verb == "run":
                self.packages([w for w in plain[1:2] if URL.search(w)], "uv")
        elif tool in ("pipx", "poetry", "pdm", "pipenv", "rye", "pixi", "composer", "bundle", "bundler", "pod"):
            base = self.at(_get(flags, "-C", "--directory", "--project", "-p") or ".")
            if tool == "composer" and verb == "global":
                plain, verb = plain[1:], second
            if tool in ("bundle", "bundler") and not verb:
                verb = "install"
            if tool == "pipx" and verb in ("install", "run", "runpip"):
                self.packages([_get(flags, "--spec")] if _get(flags, "--spec") else plain[1:2], tool)
            elif verb == "create-project":
                self.packages(plain[1:2], tool)
            elif verb in ("add", "require") and tool != "pipx":
                self.packages(plain[1:], tool, base)
                self.project(base, tool)
            elif verb in ("install", "sync", "update", "i") and tool != "pipx":
                if tool == "pipenv":
                    self.packages(plain[1:], tool, base)
                self.add(LOCAL, base, tool)
        elif tool == "cargo" and verb in ("install", "add", "binstall", "generate"):
            if _get(flags, "--path"):
                self.add(LOCAL, self.at(_get(flags, "--path")), tool)
            elif _get(flags, "--git"):
                s.actions.append(Action(DIRECT, _get(flags, "--git"), tool))
            else:
                self.packages(plain[1:], tool)
        elif tool == "go" and verb in ("install", "get", "run"):
            named = plain[1:2] if verb == "run" else plain[1:]
            for spec in named:
                if spec.startswith("."):
                    if verb == "install":
                        self.add(LOCAL, self.at(spec.replace("...", "").rstrip("/") or "."), tool)
                elif "." in spec.split("/")[0] and "/" in spec:
                    self.packages([spec], tool)
        elif tool == "gem" and verb == "install":
            self.packages(plain[1:], tool)
        elif tool == "brew" and verb == "bundle":
            self.add(LOCAL, self.here, tool)
        elif tool == "brew" and verb in ("install", "reinstall", "tap"):
            self.packages(plain[1:2] if verb == "tap" else plain[1:], tool)
        elif tool in ("conda", "mamba", "micromamba"):
            if verb in ("install", "create", "env"):
                file = _get(flags, "-f", "--file")
                if file:
                    self.add(SCRIPT, self.at(file), tool)
                elif verb == "install":
                    self.packages(plain[1:], tool)
        elif tool == "deno" and verb in ("install", "run", "x"):
            self.packages([w for w in plain[1:2] if URL.search(w) or w.startswith(("npm:", "jsr:"))], tool)
        elif tool in ("make", "gmake", "just", "task", "ninja"):
            plain, flags = _flags(rest, "-C --directory -f -o -W -I")
            if any(n in ("-n", "--dry-run", "--just-print") for n, _ in flags):
                return
            if any(re.match(r"(?i)^(install|setup|bootstrap|deps)", w) for w in plain):
                folder = next((w[2:] for w in rest if re.match(r"^-C.", w)), "") or _get(flags, "-C", "--directory")
                self.add(LOCAL, self.at(folder or "."), tool)
        elif tool in ("apt", "apt-get", "dnf", "yum", "dpkg", "rpm", "installer", "msiexec", "zypper", "apk"):
            for word in rest:                   # a package file; plain names come from the system's own source
                if PACKED.search(word):
                    self.packages([word if URL.search(word) or "/" in word else "./" + word], tool)
        elif tool in ("winget", "choco", "scoop") and verb in ("install", "add"):
            self.packages([_get(flags, "--id")] if _get(flags, "--id") else plain[1:], tool)
        elif tool in ("nix", "cookiecutter", "copier"):
            self.packages([re.sub(r"^gh:", "github:", w) for w in (
                plain[2:] if verb == "profile" else plain[1:2] if verb in ("run", "shell", "copy") else plain[:1] if tool != "nix" else [])], tool)
        elif tool in ("code", "cursor", "codium", "windsurf"):
            extension = _get(_flags(rest, "--install-extension")[1], "--install-extension")
            if extension:
                self.packages([extension], "editor extension")
        elif tool == "claude":
            self.claude(rest)

    def claude(self, rest: List[str]) -> None:
        plain, flags = _flags(rest, "--plugin-dir --model -m --mcp-config --scope -s -t --transport -e --env --header -H")
        folder = _get(flags, "--plugin-dir")
        if folder:
            self.add(LOCAL, self.at(folder), "Claude plugin")
        if plain[:1] in (["plugin"], ["plugins"]) and len(plain) > 2:
            if plain[1] in ("install", "i"):
                self.packages(plain[2:3], "Claude plugin")
            elif plain[1:3] == ["marketplace", "add"] and len(plain) > 3:
                self.packages(plain[3:4], "Claude plugin marketplace")
        elif plain[:1] == ["mcp"] and plain[1:2] in (["add"], ["add-json"]) and len(plain) > 2:
            self.packages(plain[2:3], "MCP server")

    def clone(self, target: str) -> None:
        self.state.actions.append(Action(CLONE, "" if _unknown(target) else target))
        self.got(target, self.state.clones)

    def git(self, rest: List[str]) -> None:
        base, i = self.here, 0
        while i < len(rest) and rest[i].startswith("-"):
            if rest[i] == "-C" and i + 1 < len(rest):
                base = self.at(rest[i + 1], base)
            i += 2 if rest[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path") else 1
        verb = rest[i] if i < len(rest) else ""
        plain, flags = _flags(rest[i + 1:], "-b --branch --depth -o --origin --reference --reference-if-able -c "
                                            "--config -j --jobs -u --upload-pack --filter --template --revision "
                                            "--separate-git-dir --shallow-since --shallow-exclude --server-option")
        if verb == "clone" and plain:
            self.clone(self.at(plain[1] if len(plain) > 1 else _repo_dir(plain[0]), base))
        elif verb == "submodule" and plain[:1] == ["add"] and len(plain) > 1:
            self.clone(self.at(plain[2] if len(plain) > 2 else _repo_dir(plain[1]), base))
        elif verb == "fetch":
            self.state.fetched = True
        elif self._moves(verb, plain, [n for n, _ in flags], "--" in rest):
            self.state.changed.append(git_root(base) or base)

    def _moves(self, verb: str, plain: List[str], flags: List[str], paths: bool) -> bool:
        """Does this Git command put other content in the folder than was there before?"""
        if verb in ("pull", "merge", "rebase", "cherry-pick", "am", "subtree"):
            return "--abort" not in flags
        if verb == "submodule":
            return plain[:1] == ["update"]
        if verb == "reset":
            return "--hard" in flags and (self.state.fetched or plain[:1] not in ([], ["HEAD"]))
        if verb in ("checkout", "switch"):
            made = any(f in ("-b", "-c", "-B", "-C", "--create", "--orphan") for f in flags)
            files = paths or (plain and os.path.exists(self.at(plain[0])))
            return not files and bool(plain) and (not made or any("/" in w for w in plain[-1:]) and self.state.fetched)
        return False

    def hub(self, tool: str, rest: List[str]) -> None:
        if rest[:1] == ["api"] or rest[:2] == ["gist", "view"]:
            self.state.url = "GitHub"
            self.feed = ("net", self.state.url)
            return
        own = rest[:rest.index("--")] if "--" in rest else rest
        plain, flags = _flags(own, "-R --repo -u --upstream-remote-name -b --branch -p --pattern -D --dir -t --template")
        if plain[:2] == ["repo", "clone"] or (tool == "hub" and plain[:1] == ["clone"]):
            named = plain[1 if tool == "hub" else 2:]
            if named:
                self.clone(self.at(named[1] if len(named) > 1 else _repo_dir(named[0])))
        elif plain[:2] == ["repo", "fork"] and any(n == "--clone" for n, _ in flags) and len(plain) > 2:
            self.clone(self.at(_repo_dir(plain[2])))
        elif plain[:2] in (["pr", "checkout"], ["pr", "co"], ["mr", "checkout"], ["co"]):
            self.state.changed.append(self.here)
        elif plain[:2] in (["release", "download"], ["run", "download"]):
            self.got(self.at(_get(flags, "-D", "--dir") or "."), self.state.spills)
        elif plain[:2] == ["extension", "install"] and len(plain) > 2:
            self.packages([plain[2] if plain[2] == "." or "://" in plain[2]
                           else "https://github.com/" + plain[2]], tool)


def _unwrap(words: List[str], values: str, skip: int) -> List[str]:
    """The words after a wrapper's own flags (and `skip` plain words)."""
    takes = set(values.split())
    i = 0
    while i < len(words):
        word = words[i]
        if word == "--":
            i += 1
            break
        if word.startswith("-") and len(word) > 1:
            i += 2 if word in takes or (re.match(r"^-[A-Za-z]{2,6}$", word) and "-" + word[-1] in takes) else 1
        elif _ASSIGN.match(word):
            i += 1
        else:
            break
    return words[i + skip:]


def _within(target: str, places: List[str]) -> bool:
    return any(target == p or target.startswith(p.rstrip(os.sep) + os.sep) for p in places)


def house(path: str) -> Tuple[str, ...]:
    """For a path in a folder that an assistant loads from: (that assistant's folder, the place
    in it, the one item it belongs to or "" for the whole folder). Otherwise ()."""
    if _unknown(path) or len(path) > 4000:
        return ()
    plain = path.replace("\\", "/")
    for pattern in _HOUSE:
        found = pattern.match(plain)
        if found:
            root, kind, rest = found.group(1), found.group(2) or "", found.group(3) or ""
            unit = path[:len(path) - len(rest)] + rest.split("/")[0] if rest else ""
            return root, "/".join(p for p in (".claude", kind.lower(), rest) if p), unit
    return ()


def _has_project(folder: str) -> bool:
    return any(os.path.exists(os.path.join(folder, name)) for name in MANIFESTS + (".git", "Makefile"))


def _loop(words: List[str]) -> str:
    for word in words[:4]:
        if word in ("for", "while", "until", "select"):
            return word
        if word not in ("do", "then", "else", "{", "!"):
            break
    return ""


def _unknown(text: str) -> bool:
    return _NO in text or _NET in text


def _downloads(text: str) -> bool:
    return bool(re.search(r"(?i)download(?:string|data|file)|invoke-(?:webrequest|restmethod)|\b(?:iwr|irm|curl|wget)\b", text))


def _version(rest: List[str]) -> bool:
    return bool(rest) and all(w in ("--version", "-v", "-V", "version", "--help", "-h", "help") for w in rest)


def git_root(path: str) -> str:
    while path and not _unknown(path):
        if os.path.exists(os.path.join(path, ".git")):
            return path
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return ""


def parse(command: str, cwd: str, ps: bool = False, home: str = "") -> List[Action]:
    if len(command) > MAX_COMMAND:
        return [Action(UNCLEAR, "this very long command")]
    state = _State(home or os.path.expanduser("~"), ps)
    cwd = os.path.normpath(cwd)                 # on Windows it may arrive with forward slashes
    _Run(cwd, state, {}).run(_CONTROL.sub(" ", command.replace("\r\n", "\n")))
    unique: Dict[Tuple[str, str, str], Action] = {}
    for action in state.actions:
        key = (action.kind, action.target, action.place)
        if key not in unique or (action.fresh and not unique[key].fresh):
            unique[key] = action
    return list(unique.values())
