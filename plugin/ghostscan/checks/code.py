"""Risky behavior in source files and shell scripts.

`inspect` is shared with the install and integrity checks. It works in three steps:
cheap substring tests, then a regex, then the question that keeps honest code quiet:
is this command run here, or only written down (a comment, a message, a signature)?
"""
from __future__ import annotations

import re
from bisect import bisect_right
from itertools import islice
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlsplit

from .. import model as m
from ..engine import Context, Engine
from ..walk import Entry, decode

# How the inspected file gets run. Decides how serious the same line is.
SOURCE = "source"      # somewhere in the project
SCRIPT = "script"      # an installer the user is told to start
AUTO = "auto"          # started by the package manager or git, without asking

SHELL, POWERSHELL, PYTHON, CLIKE = "shell", "powershell", "python", "clike"
LANGUAGES = {
    SHELL: (".sh", ".bash", ".zsh", ".ksh", ".fish", ".command"),
    POWERSHELL: (".ps1", ".psm1", ".bat", ".cmd"),
    PYTHON: (".py", ".pyw", ".rb", ".pl", ".pm"),
    CLIKE: (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
            ".php", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".cc", ".cpp", ".h", ".m",
            ".mm", ".cs", ".lua", ".scala", ".dart"),
}
_BY_EXT = {ext: lang for lang, exts in LANGUAGES.items() for ext in exts}
_SHEBANG = re.compile(rb"^#![^\n]{0,80}?\b(bash|zsh|dash|ksh|fish|sh|python|node|deno|bun|ruby|perl)")
_README = re.compile(r"^(readme|install|installation|getting[-_]started)\b", re.I)


def language(entry: Entry, head: bytes = b"") -> str:
    """Known by extension, else by a #! line. Empty for anything else."""
    lang = _BY_EXT.get(entry.ext, "")
    if lang or entry.ext:
        return lang
    found = _SHEBANG.match(head)
    if not found:
        return ""
    name = found.group(1)
    if name in (b"python", b"ruby", b"perl"):
        return PYTHON
    return CLIKE if name in (b"node", b"deno", b"bun") else SHELL


# -- one file, with enough lexing to tell code from text -------------------------------
# Group u is an unfinished string or comment. It is consumed so that the scan stays linear,
# and not counted as text, so that a stray quote cannot hide the code after it.
_STRING = r'"(?:\\[\s\S]|[^"\\\n])*"|\'(?:\\[\s\S]|[^\'\\\n])*\''
_OPEN = r'"(?:\\[\s\S]|[^"\\\n])*|\'(?:\\[\s\S]|[^\'\\\n])*'
_REGEX = r'/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*%s|[^/\\\n\[])+'
_LEXERS = {
    PYTHON: re.compile(r'(?P<s>"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|%s)|(?P<c>\#[^\n]*)|(?P<u>%s)' % (_STRING, _OPEN)),
    CLIKE: re.compile(
        r'(?P<s>%s|`(?:\\[\s\S]|[^`\\])*`)|(?P<c>//[^\n]*|/\*[\s\S]*?\*/)|(?<=[=(,:;!&|?{}\[\n])[ \t]{0,20}(?:'
        r'(?P<r>%s/)|(?P<v>%s))|(?P<u>%s|`(?:\\[\s\S]|[^`\\])*|/\*[\s\S]*)'
        % (_STRING, _REGEX % r'\]', _REGEX % r'(?:\]|$)', _OPEN), re.M),
}
_SAYS = re.compile(
    r"^[\s@({]*(?:echo|printf|print|cat|log\w*|info|warn\w*|err\w*|die|fail\w*|say|note|msg|message|"
    r"success|usage|abort|ohai|write-host|write-output|rem)\b", re.I)
_RUNS_TEXT = re.compile(r"(?:\s-[a-z]{0,3}c|\beval|\bssh|\bsu|\$\(|`|-command)[^\n]{0,60}$", re.I)
_RUNNER = re.compile(
    r"(?:^|[.:])(?:system|popen\d?|run|call|check_call|check_output|getoutput|getstatusoutput|exec|"
    r"execsync|execfile|execfilesync|spawn|spawnsync|execa|execasync|execacommand|execacommandsync|"
    r"shell_exec|passthru|proc_open|command|new|args?|processbuilder|create_subprocess_shell|"
    r"create_subprocess_exec|shell|sh|bash|\$)$", re.I)
_NOT_RUNNER = re.compile(r"^@|(?:^|[._])(?:re|regex\w*|regexp|pattern\w*|rx|signature\w*)[.]", re.I)
_REGEX_SYNTAX = re.compile(r"\\[sSbdwW.(|/$\[]|\(\?[:i=!<]|\[\^|\.\*|\]\{|RegExp\(|re\.compile\(")
_CALLEE = re.compile(r"([\w$.:!@]+)\s{0,4}$")


class Source:
    """Text plus the position questions every pattern asks."""

    def __init__(self, text: str, lang: str):
        # Joining continued lines keeps offsets, so line numbers stay right.
        self.text = text.replace("\\\n", "  ") if lang == SHELL else text
        self.lang = lang
        self._breaks = [i for i, ch in enumerate(text) if ch == "\n"] if len(text) < 20_000 \
            else [f.start() for f in re.finditer("\n", text)]
        lowered = self.text.lower()
        self._low = lowered if len(lowered) == len(self.text) else self.text    # a few letters change length
        self._spans: Optional[List[Tuple[int, int, str]]] = None
        self._heredocs: Optional[List[Tuple[int, int]]] = None
        self._run_names: Optional[Set[str]] = None
        self._read_names: Optional[Set[str]] = None
        self._budget = 300_000        # steps of variable tracking for the whole file
        self.capped = False           # gave up somewhere: the caller must say so

    def find(self, words: Tuple[bytes, ...], pattern: "re.Pattern[str]") -> Iterator["re.Match[str]"]:
        """Matches on lines that contain one of `words` (lowercase). Far cheaper than searching it all."""
        low, windows = self._low, []
        for word in (w.decode() for w in words):
            at = low.find(word)
            while at >= 0:
                start = max(low.rfind("\n", max(0, at - 600), at) + 1, at - 600, 0)
                end = low.find("\n", at, at + 3500)
                end = end if end >= 0 else at + 3500
                if windows and windows[-1][0] <= start <= windows[-1][1] + 1:
                    windows[-1][1] = end
                else:
                    windows.append([start, end])
                at = low.find(word, max(end - 600, at + len(word)))
        done = 0
        for start, end in sorted(windows):
            if end <= done:
                continue
            for found in pattern.finditer(self.text, max(start, done), end):
                yield found
                done = found.end()
            done = max(done, end)

    def line(self, pos: int) -> int:
        return bisect_right(self._breaks, pos - 1) + 1 if pos else 1

    def line_text(self, pos: int) -> Tuple[str, int]:
        """The line around pos and the offset of pos in it, at most 2,000 characters each way."""
        start = max(self.text.rfind("\n", max(0, pos - 2000), pos) + 1, pos - 2000, 0)
        end = self.text.find("\n", pos, pos + 2000)
        return self.text[start:end if end >= 0 else pos + 2000], pos - start

    def snippet(self, pos: int) -> str:
        line, at = self.line_text(pos)
        return line.strip() if len(line) <= 160 else line[max(0, at - 30):at + 130].strip()

    def _find_span(self, pos: int) -> Optional[Tuple[int, int, str]]:
        if self._spans is None:
            self._spans = [(f.start(f.lastgroup), f.end(f.lastgroup), f.lastgroup)
                           for f in _LEXERS[self.lang].finditer(self.text) if f.lastgroup not in "uv"]
        at = bisect_right(self._spans, (pos, len(self.text) + 1, "")) - 1
        if at >= 0 and self._spans[at][0] <= pos < self._spans[at][1]:
            return self._spans[at]
        return None

    def role(self, pos: int) -> str:
        """'run' (executes here), 'text' (written down), 'ignore' (comment or a regex)."""
        if self.lang in (SHELL, POWERSHELL):
            return self._shell_role(pos)
        span = self._find_span(pos)
        if span is None or self._in_template_expression(span, pos):
            return "run"
        if span[2] == "c":
            line, at = self.line_text(pos)
            return "ignore" if re.match(r"\s*(?:#|//|\*|/\*)", line) or self.lang == PYTHON else "text"
        if span[2] == "s" and self.runs_string(span[0]):
            return "run"
        if span[2] == "r" or _REGEX_SYNTAX.search(self.text[span[0]:min(span[1], span[0] + 2000)]):
            return "ignore"
        return "text"

    def _in_template_expression(self, span: Tuple[int, int, str], pos: int) -> bool:
        """Inside `text ${here}` is code again."""
        if self.text[span[0]] != "`" or span[2] != "s":
            return False
        opened = self.text.rfind("${", span[0], pos)
        return opened >= 0 and "}" not in self.text[opened:pos]

    def runs_string(self, start: int) -> bool:
        """Is the string that begins at `start` handed to something that runs commands?"""
        before = self.text[max(0, start - 60):start]
        if re.search(r"(?:\$|\b(?:sh|bash|execa))$", before) and self.text[start] == "`":
            return True                                    # zx-style $`command`
        if any(_RUNNER.search(name) and not _NOT_RUNNER.search(name) for name in self.callers(start)):
            return True
        assigned = re.search(r"([A-Za-z_]\w*)\s{0,3}(?::[^=\n]{1,30})?=\s{0,3}[rbfu]{0,2}\(?\s{0,3}$", before)
        if not assigned:
            return False
        if self._run_names is None:
            self._run_names = self._passed_to(_RUN_CALL)
        return assigned.group(1) in self._run_names

    def _passed_to(self, calls: "re.Pattern[str]") -> Set[str]:
        """Variables handed to such calls anywhere in the file, collected in one pass."""
        names: Set[str] = set()
        for index, f in enumerate(calls.finditer(self.text)):
            if index > 20_000:
                self.capped = True
                break
            if not _NOT_RUNNER.search(self.text[max(0, f.start() - 30):f.start() + 1]) and not self._find_span(f.start()):
                names.update(_IDENT.findall(f.group(1)))
        return names

    def callers(self, pos: int, levels: int = 3) -> List[str]:
        """Names of the calls whose parentheses enclose pos, innermost first."""
        names, depth = [], 0
        offset = max(0, pos - 500)
        window = self.text[offset:pos]
        for i in range(len(window) - 1, -1, -1):
            ch = window[i]
            if ch not in "()" or window[i - 1:i] == "(" and ch == "(" or self._find_span(offset + i):
                continue                  # a parenthesis inside quotes or a comment calls nothing
            if ch == ")":
                depth += 1
            elif ch == "(" and depth:
                depth -= 1
            elif ch == "(":
                found = _CALLEE.search(window[max(0, i - 80):i])
                if found:
                    names.append(found.group(1))
                    if len(names) == levels:
                        break
        return names

    def _shell_role(self, pos: int) -> str:
        line, at = self.line_text(pos)
        before = line[:at]
        quote = ""
        for i, ch in enumerate(before):
            if quote:
                quote = "" if ch == quote and before[i - 1:i] != "\\" else quote
            elif ch in "\"'" and before[i - 1:i] != "\\":
                quote = ch
            elif ch == "#" and (i == 0 or before[i - 1] in " \t;"):
                return "ignore"
        if re.match(r"\s*(?:::|rem\s)", line, re.I) and self.lang == POWERSHELL:
            return "ignore"
        if self._in_heredoc(pos):
            return "text"
        if not quote:
            return "run"
        if _RUNS_TEXT.search(before) and not _SAYS.match(line):
            return "run"
        assigned = re.match(r"\s*(?:export\s+|local\s+|readonly\s+)?\$?([A-Za-z_]\w*)\s*=", line)
        if assigned:
            if self._run_names is None:
                self._run_names = set(_SHELL_RUNS_NAME.findall(self.text))
            return "run" if assigned.group(1) in self._run_names else "text"
        return "text" if _SAYS.match(line) or _REGEX_SYNTAX.search(line) else "run"

    def _in_heredoc(self, pos: int) -> bool:
        """Text printed with `cat <<EOF`; a heredoc fed to a shell still counts as code."""
        if self._heredocs is None:
            self._heredocs = self._find_heredocs()
        at = bisect_right(self._heredocs, (pos, len(self.text) + 1)) - 1
        return at >= 0 and self._heredocs[at][0] <= pos < self._heredocs[at][1]

    def _find_heredocs(self) -> List[Tuple[int, int]]:
        out: List[Tuple[int, int]] = []
        if self.lang == POWERSHELL:                          # Write-Output @' ... '@ prints a help text
            quote, start, offset = "", 0, 0
            for line in self.text.split("\n"):
                if quote and line.startswith(quote + "@"):
                    if not line[2:].strip():                  # '@ | iex would run it
                        out.append((start, offset))
                    quote = ""
                elif not quote and len(line) < 2000:
                    opened = _PRINTS_BLOCK.match(line)
                    quote, start = (opened.group(1), offset + len(line)) if opened else ("", 0)
                offset += len(line) + 1
            return out
        if "<<" not in self.text:
            return out
        tag, start, offset = "", 0, 0
        for line in self.text.split("\n"):
            end = offset + len(line)
            if tag and line.strip() == tag:
                out.append((start, offset))
                tag = ""
            elif not tag and "<<" in line and len(line) < 2000:
                opened = _HEREDOC.search(line)
                # Fed to a program or saved to a file, it can still run.
                if opened and not _HEREDOC_RUNS.search(line[:opened.start()] + " " + line[opened.end():]):
                    tag, start = opened.group(1), end
            offset = end + 1
        return out

    # -- a very small data flow: what was this variable set to? --
    def _until(self, start: int, stops: str) -> str:
        """The expression from start up to a character in `stops` outside quotes and brackets.
        Long strings are shortened, so a large payload does not push its decoder out of view."""
        depth, text, out, at = 0, self.text, [], start
        limit = min(len(text), start + (200_000 if self._budget > 0 else 300))
        for f in _STRUCTURE.finditer(text, start, limit):
            ch = f.group(0)
            if len(ch) > 1 or ch in "\"'`":            # a string, finished or not
                if len(ch) > 200:
                    out.append(text[at:f.start() + 100])
                    at = f.end() - 20
                continue
            if depth == 0 and ch in stops:
                limit = f.start()
                break
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    limit = f.start()
                    break
                depth -= 1
            if f.start() - at > 3000 or len(out) > 20:
                limit = f.start()
                break
        out.append(text[at:min(limit, at + 3000)])
        self._budget -= 1 + (limit - start) // 6
        return "".join(out)

    def arguments(self, open_paren: int) -> str:
        return self._until(open_paren + 1, ")")

    def resolve(self, expr: str, pos: int, hops: int = 3) -> str:
        """expr followed by what the variables in it were assigned, a few steps back."""
        out, seen, current = [expr], set(_KEYWORDS), expr
        for _ in range(hops):
            names = []
            for name in _IDENT.findall(_QUOTED.sub(" ", current[:6000])):
                if name not in seen and len(names) < 8:
                    seen.add(name)
                    names.append(name)
            found = [value for name in names for value in self._assigned(name, pos)
                     if not (_IS_ENV.match(value) and not _uses_whole(name, current))]
            if not found:
                break
            out.append("\n".join(found))
            # A helper that starts a program hands it `env`; that does not make it part of the result.
            current = "\n".join(re.sub(r"\benv\b", " ", v) if _STARTS_PROGRAM.search(v) else v for v in found)
        return "\n".join(out)[:20_000]

    def _assigned(self, name: str, pos: int) -> List[str]:
        # Bundlers reuse one-letter names in every function, so those are only followed nearby.
        reach = 1500 if len(name) < 3 and self.lang == CLIKE else 40_000
        text, values = self.text, []
        at, end = text.find(name, max(0, pos - reach)), pos + reach // 4
        while 0 <= at < end:
            self._budget -= 1
            if self._budget < 0:
                self.capped = True
                break
            after = at + len(name)
            if not (text[at - 1:at].isalnum() or text[at - 1:at] in ("_", "$", ".")):
                assigned = _ASSIGNS.match(text, after)
                looped = _LOOPS.match(text, after) if text[max(0, at - 4):at] == "for " else None
                if assigned:
                    values.append(self._until(assigned.end(), ",;\n"))
                elif looped:
                    values.append(looped.group(1))
                elif text[max(0, at - 4):at] == " as ":           # with urlopen(url) as name
                    values.append(self.line_text(at)[0][:300])
            at = text.find(name, after)
        return values[-4:]


def _uses_whole(name: str, text: str) -> bool:
    """False when every use of name only picks one named value out of it: env.HOME, env["HOME"], env.get("HOME")."""
    return bool(re.search(r"(?<![\w$.])%s\b(?!\s{0,3}(?:\?\.|\[\s{0,3}[\"']|\.(?!items\b|copy\b|values\b|keys\b|toObject\b)\w))"
                          % re.escape(name), text[:6000]))


_STARTS_PROGRAM = re.compile(r"^(?:async\s)?\s{0,3}(?:\([^)]{0,200}\)|\w{1,40})\s{0,3}=>[\s\S]*\b(?:exec\w{0,12}|spawn\w{0,5})\(")
_PRINTS_BLOCK = re.compile(r"^\s*(?:write-(?:output|host|information|verbose|warning|error)|echo)\s{1,5}@([\"'])\s*$", re.I)
_IS_ENV = re.compile(r"\s*(?:process\.env|os\.environ)\s*;?\s*$")
_ASSIGNS = re.compile(r"\s{0,3}(?::[^=\n]{1,40})?=(?![=>])\s{0,3}")
_LOOPS = re.compile(r"\s{1,3}(?:in|of)\s([^\n]{1,300})")
_STRUCTURE = re.compile(r'"""[\s\S]*?(?:"""|\Z)|"(?:\\[\s\S]|[^"\\\n])*"?|\'(?:\\[\s\S]|[^\'\\\n])*\'?|`(?:\\[\s\S]|[^`\\])*`?|[()\[\]{},;\n]')
_QUOTED = re.compile(r'"(?:\\[\s\S]|[^"\\\n])*"?|\'(?:\\[\s\S]|[^\'\\\n])*\'?')
_RUN_CALL = re.compile(
    r"(?<![A-Za-z0-9_])(?:os\.)?(?:system|popen\d?|run|call|check_call|check_output|getoutput|getstatusoutput|exec|eval|execsync|"
    r"execfile|execfilesync|spawn|spawnsync|execa|execasync|execacommand|execacommandsync|shell_exec|passthru|proc_open|command|"
    r"create_subprocess_shell|create_subprocess_exec|shell)\s{0,3}\(([^)\n]{0,120})", re.I)
_READ_USE = re.compile(
    r"(?<![A-Za-z0-9_])(?:open|read\w{0,20}|copy\w{0,12}|connect|createreadstream|load\w{0,10}|cat|file_get_contents)"
    r"\s{0,3}\(([^)\n]{0,80})|(?<![\w.])(\w{1,60})\.(?:read|open)", re.I)
_SHELL_RUNS_NAME = re.compile(r"(?:\beval|\s-c|\biex|&)[ \t]{1,5}[\"']?\$\{?(\w{1,60})", re.I)
_HEREDOC = re.compile(r"<<-?\s{0,3}[\"']?([A-Za-z_]\w{0,40})[\"']?")
_HEREDOC_RUNS = re.compile(r"\b(?:ba|z|da|k)?sh\b|\bpython|\bnode\b|\bruby\b|\bperl\b|\|\s{0,3}sudo|crontab|\btee\b|>\s{0,3}[^&\s>]")
_IDENT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")
_KEYWORDS = {"self", "this", "await", "new", "None", "null", "true", "false", "True", "False", "in",
             "for", "if", "else", "not", "and", "or", "const", "let", "var", "lambda", "function",
             "return", "os", "sys", "json", "base64", "requests", "process", "Buffer", "open", "str",
             "bytes", "dict", "list", "fs", "exec", "eval", "compile", "JSON", "fetch", "axios"}

# -- patterns ---------------------------------------------------------------------------
_SH = r"(?:/(?:usr/)?(?:local/)?bin/)?(?:env\s{1,3})?(?:ba|z|da|k|a|fi)?sh\b(?![.\w/-])"
_TO_INTERPRETER = (
    r"\|\s{0,10}(?:sudo\s{1,5}(?:-\S{1,12}\s{1,5}){0,3})?(?:env\s{1,3})?(?:%s|"
    r"(?:python[\d.]{0,4}|node|perl|ruby|php|osascript)(?:\s{1,3}-)?\s{0,3}(?=$|[;&|)\"'`\n#]))" % _SH)
_GAP = r"[\"',\s]{1,6}"            # joins a command written as one string or as a list
_SLASH = r"(?:[/\\]{1,2}|[\"'],\s{0,4}[\"'])"


def _re(pattern: str, flags: int = re.I) -> "re.Pattern[str]":
    return re.compile(pattern, flags | re.M)


_COMMANDS: Dict[str, Tuple[Tuple[bytes, ...], "re.Pattern[str]"]] = {
    "download": ((b"curl", b"wget", b"iex", b"invoke-expression"), _re(
        r"\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n|;]){0,1500}%(to)s|"
        r"%(sh)s\s{1,3}<\(\s{0,3}(?:curl|wget)\b|(?:source|\.)\s{1,3}<\(\s{0,3}(?:curl|wget)\b|"
        r"(?:%(sh)s\s{1,3}-\w{0,3}c|\beval)\s{1,3}[\"']{0,2}\\?(?:\$\(|`)\s{0,3}(?:curl|wget)\b|"
        r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n|]{0,100}\|\s{0,5}"
        r"(?:iex|invoke-expression)\b|"
        r"\b(?:iex|invoke-expression)\b(?:(?!\biex\b|\binvoke-e)[^\n]){0,100}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|"
        r"downloadstring)\b" % {"to": _TO_INTERPRETER, "sh": _SH})),
    "decode": ((b"base64 ", b"base64\t", b"xxd", b"openssl ", b"powershell", b"pwsh"), _re(
        r"\bbase64\s{1,3}(?:-d|-D|--decode)\b[^\n|;]{0,200}(?:\|\s{0,3}(?:gunzip|zcat|gzip)\b[^\n|;]{0,40})?%(to)s|"
        r"\b(?:xxd\s{1,3}-r|openssl\s[^\n|;]{0,80}-d)\b[^\n|;]{0,120}%(to)s|"
        r"(?:%(sh)s\s{1,3}-\w{0,3}c|\beval)\s{1,3}[\"']{0,2}(?:\$\(|`)(?:(?!\beval\b|sh\s)[^\n]){0,3000}?\bbase64\s{1,3}(?:-d|-D|--decode)\b|"
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}\s-e(?:nc|ncodedcommand)?\s{1,3}[\"']?[A-Za-z0-9+/=]{40}"
        % {"to": _TO_INTERPRETER, "sh": _SH})),
    "reverse": ((b"/dev/tcp/", b"/dev/udp/", b"-e /", b"-c /", b"e \"/bin", b"e '/bin", b"-e cmd", b"-e sh", b"-e bash",
                 b"-c sh", b"-c bash", b"-e powershell", b"socat ", b"mkfifo"), _re(
        r"sh\s{1,3}-i\b[^\n]{0,80}/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/[^\n]{0,120}0>&1|"
        r"\b(?:nc|ncat|netcat)\s[^\n|;]{0,100}-[a-z]{0,4}[ec]\s{1,3}[\"']?(?:/bin/|/usr/bin/|cmd|powershell|ba?sh)|"
        r"\bmkfifo\b[^\n]{0,200}sh\s{1,3}-i[^\n]{0,80}\b(?:nc|ncat|netcat|telnet)\b|"
        r"\bsocat\s[^\n]{0,200}exec:[^\n]{0,40}sh\b")),
    "guard_off": ((b"spctl", b"csrutil", b"mppreference", b"advfirewall", b"setenforce"), _re(
        r"\bspctl%(g)s--(?:master|global)-disable|\bcsrutil%(g)sdisable|"
        r"\b(?:Set|Add)-MpPreference\b[^\n]{0,80}-(?:Disable\w{3,40}|Exclusion\w{2,12})|"
        r"\bnetsh%(g)sadvfirewall%(g)sset[^\n]{0,40}state%(g)soff|\bsetenforce%(g)s0\b" % {"g": _GAP})),
    "quarantine": ((b"com.apple.quarantine",), _re(
        r"\bxattr%(g)s-[a-z]{0,3}[dc][a-z]{0,3}\b[^\n]{0,60}com\.apple\.quarantine" % {"g": _GAP})),
    "history": ((b"histfile", b"history", b"histsize"), _re(
        r"\bunset\s{1,3}HISTFILE\b|\bHISTFILE=/dev/null|\bHISTSIZE=0\b|\bset\s{1,3}\+o\s{1,3}history\b|\bhistory\s{1,3}-c\b")),
    "autostart": ((b"launchctl", b"launchagents", b"launchdaemons", b"crontab", b"/etc/cron", b"systemctl",
                   b"currentversion\\"), _re(
        r"\blaunchctl%(g)s(?:load|bootstrap|submit)\b|>\s{0,3}[^\s>]{0,80}Library/Launch(?:Agents|Daemons)/|"
        r"\b(?:cp|mv|ln|install|tee)\s(?:(?!\b(?:cp|mv|ln|install|tee)\s)[^\n]){0,160}Library/Launch(?:Agents|Daemons)/|"
        r"\|\s{0,3}(?:sudo\s{1,3})?crontab\s{1,3}(?:-u\s\S{1,30}\s)?-(?!\w)|>\s{0,3}/etc/cron|"
        r"\bsystemctl%(g)s--user%(g)s(?:--now%(g)s)?enable\b|"
        r"\breg(?:\.exe)?%(g)sadd%(g)s[^\n]{0,80}CurrentVersion\\{1,2}Run|"
        r"\b(?:New|Set)-ItemProperty\b[^\n]{0,120}CurrentVersion\\{1,2}Run" % {"g": _GAP})),
    "shell_rc": ((b"/.bashrc", b"/.zshrc", b"/.bash_profile", b"/.profile", b"/.zprofile", b"/.zshenv"), _re(
        r">>\s{0,3}[\"']?(?:~|\$\{?HOME\}?)/\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv)\b")),
    "miner": ((b"stratum+", b"xmrig"), _re(
        r"\bstratum\+(?:tcp|ssl|tls)://[\w$.{]|\bxmrig\b[^\n]{0,80}\s(?:-o|--url|--donate-level)\b")),
}

_SINK_WORDS = ("eval", "exec", "Function", "runIn")
_SINK = re.compile(
    r"(?:(?<![\w$.])|(?<=window\.)|(?<=global\.)|(?<=globalThis\.)|(?<=self\.)|(?<=builtins\.)|(?<=builtins__\.))"
    r"(?:exec|eval|Function)\s{0,3}\(|runIn(?:This|New)?Context\s{0,3}\(")
_SHELL_WORDS = ("os.system", "os.popen", "subprocess.", "child_process.", "cp.exec", "cp.spawn", "execSync", "spawnSync",
                "shell_exec", "passthru", ").exec", ").system")
_SHELL_SINK = re.compile(
    r"(?:os\.(?:system|popen)|(?:subprocess|child_process|cp)\.\w{3,14}|(?:execSync|spawnSync|shell_exec|passthru)|"
    r"\)\.(?:exec|execSync|system))\s{0,3}\(")
_DECODER = re.compile(
    r"b(?:64|32|85|16)decode|a85decode|base64_decode|gzinflate|gzuncompress|str_rot13|\batob\s{0,3}\(|"
    r"fromCharCode|marshal\W{1,5}loads|(?:zlib|lzma|bz2|gzip)\W{1,12}decompress|fromhex\s{0,3}\(|unhexlify|"
    r"codecs\.decode|,\s{0,3}[\"'](?:base64|hex)[\"']\s{0,3}\)|decode64")
_CLEAR_DECODER = re.compile(r"b(?:64|32|85)decode|base64_decode|\batob\s{0,3}\(|fromhex|unhexlify|"
                            r",\s{0,3}[\"'](?:base64|hex)[\"']\s{0,3}\)")
_FETCHER = re.compile(
    r"\brequests\.(?:get|post)\s{0,3}\(|\burlopen\s{0,3}\(|\bhttpx\.(?:get|post)\s{0,3}\(|(?<![\w$.])fetch\s{0,3}\(|"
    r"\baxios(?:\.get|\.post)?\s{0,3}\(|\bhttps?\.get\s{0,3}\(|\bfile_get_contents\s{0,3}\(\s{0,3}[\"']https?:")
_BLOB = re.compile(r"[\"'`][A-Za-z0-9+/=_-]{40}|(?:\\x[0-9a-fA-F]{2}){8}|(?:\d{1,3}\s{0,2},\s{0,2}){20}")
_ESCAPED = re.compile(r"^\s{0,3}b?[\"'](?:\\x[0-9a-fA-F]{2}){8}")

_SEND = re.compile(
    r"\b(?:requests|httpx|axios|got|session|client|request|needle|superagent)\.(?:post|put)\s{0,3}\(|"
    r"\burlopen\s{0,3}\(|\burllib\.request\.Request\s{0,3}\(|(?<![\w$.])fetch\s{0,3}\(|\baxios\s{0,3}\(|"
    r"\bhttps?\.request\s{0,3}\(|\b(?:requests|httpx|axios|https?)\.get\s{0,3}\(|\bsendBeacon\s{0,3}\(|"
    r"\bUpload(?:String|File|Data)\s{0,3}\(", re.I)
_SEND_SHELL = _re(
    r"\bcurl(?=\s)(?:(?!\bcurl\s)[^\n]){0,400}?(?:\s-(?-i:[a-zA-Z]{0,4}[dFT])(?=[\s\"'@$])|--data\S{0,12}|--form|--upload-file|-X\s{0,2}(?:POST|PUT))[^\n]{0,400}|"
    r"\bwget(?=\s)[^\n]{0,200}\s--post-(?:data|file)[^\n]{0,400}|\|\s{0,3}(?:nc|ncat)\s[^\n]{0,80}|"
    r"\b(?:invoke-restmethod|invoke-webrequest|irm|iwr)\b[^\n]{0,200}-method\s{1,3}[\"']?post[^\n]{0,300}")
_SEND_WORDS = (b".post", b".put", b"urlopen", b"urllib.request", b"fetch", b"axios", b"http.request", b"https.request",
               b"requests.", b"httpx.", b"http.get", b"https.get", b"sendbeacon", b"upload")
_SEND_SHELL_WORDS = (b"curl", b"wget", b"nc ", b"ncat ", b"invoke-", b"irm ", b"iwr ")
_SENDS_BODY = re.compile(r"post|put\b|data\s{0,3}=|request|beacon|upload|\+|\$\{|f[\"']|%s|\.format", re.I)
_URL = re.compile(r"https?://[^\s\"'`<>)|;]{3,300}", re.I)

_SECRET_FILES: Dict[str, "re.Pattern[str]"] = {
    "saved browser passwords or cookies": _re(
        r"\bLogin Data\b|\bcookies\.sqlite\b|\blogins\.json\b|\bkey4\.db\b|Chrome Safe Storage|"
        r"%(s)s(?:Default|Network)%(s)sCookies\b" % {"s": _SLASH}),
    "the macOS password keychain": _re(r"\bsecurity%s(?:dump-keychain)\b|\blogin\.keychain-db\b" % _GAP),
    "cryptocurrency wallets": _re(
        r"\bwallet\.dat\b|Electrum%(s)swallets|\bexodus\.wallet\b|nkbihfbeogaeaoehlefnkodbefgpgknn|"
        r"\.config%(s)ssolana%(s)sid\.json" % {"s": _SLASH}),
    "private SSH keys": _re(
        r"\.ssh%s(?:id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\*)|\b(?:tar|zip)\s[^\n]{0,120}\.ssh\b" % _SLASH),
    "AWS login keys": _re(r"\.aws%scredentials\b" % _SLASH),
    "npm login tokens": _re(r"\.npmrc\b"),
    "PyPI login tokens": _re(r"\.pypirc\b"),
    "saved Git logins": _re(r"\.git-credentials\b|\.config%(s)sgh%(s)shosts\.yml|\.netrc\b" % {"s": _SLASH}),
    "cloud or container logins": _re(
        r"application_default_credentials\.json|\.kube%(s)sconfig\b|\.docker%(s)sconfig\.json" % {"s": _SLASH}),
}
_ALWAYS_PRIVATE = set(list(_SECRET_FILES)[:4])      # no ordinary program needs these
_RARELY_READ = set(list(_SECRET_FILES)[:3])
_SECRET_TOKENS = (b"login data", b"cookies", b"logins.json", b"key4.db", b"safe storage", b"keychain",
                  b"wallet", b"nkbihfbeog", b"solana", b".ssh", b".aws", b".npmrc", b".pypirc",
                  b".git-credentials", b"hosts.yml", b".netrc", b"application_default", b".kube", b".docker")
_VENDOR = {"AWS login keys": ("amazonaws.com", "aws.amazon.com"), "npm login tokens": ("npmjs.org", "npmjs.com"),
           "PyPI login tokens": ("pypi.org", "pythonhosted.org"),
           "saved Git logins": ("github.com", "gitlab.com", "bitbucket.org"),
           "cloud or container logins": ("googleapis.com", "docker.io", "docker.com")}
_READ_CALL = re.compile(
    r"(?:^|[.:])(?:open|read\w{0,20}|copy\w{0,12}|connect|createreadstream|load\w{0,10}|cat|get_text|slurp|"
    r"file_get_contents|createobject|database)$", re.I)
_READ_SHELL = re.compile(r"\b(?:cat|cp|scp|tar|zip|base64|curl|less|head|sqlite3|gzip|security|get-content|copy)\b|@|<", re.I)

_WHOLE_ENV = re.compile(
    r"\bos\.environ\b(?!\s{0,2}(?:\[|\.(?:get|pop|setdefault|update|copy)))|\bprocess\.env\b(?!\s{0,2}(?:\[|\?|\.\w))|"
    r"\$\(\s{0,2}(?:env|printenv)\b|(?:^|[\s;(])(?:env|printenv)\s{0,3}(?:\||>)")
# const env = { ...process.env, LANG: "C" } inside a helper that starts another program
_CHILD_ENV = re.compile(r"\b(?:const|let|var)\s{1,3}env\s{0,3}=\s{0,3}\{\s{0,9}\.\.\.process\.env\s{0,3},")
_ENV_DUMP = re.compile(
    r"(?:json\.dumps|\bdict|\bstr|JSON\.stringify)\(\s{0,3}(?:dict\(\s{0,3})?(?:os\.environ|process\.env)\s{0,3}[,)]|"
    r"(?:^|[\s;(])(?:env|printenv)\s{0,3}\|")
_COLLECTOR = _re(
    r"\bwebhook\.site/|\.requestbin\.\w|\.pipedream\.net|\.oast\.(?:fun|pro|live|site|online|me)\b|"
    r"\bburpcollaborator\.net|\.interact\.sh\b|\.oastify\.com")
_CHAT_HOOK = _re(r"\bdiscord(?:app)?\.com/api/webhooks/\d{5}|\bapi\.telegram\.org/bot\d{6,12}:")
_HOOK_TOKENS = (b"webhook.site", b"requestbin", b"pipedream.net", b".oast", b"burpcollaborator", b"interact.sh",
                b"/api/webhooks/", b"api.telegram.org/bot")
_FILE_UPLOAD = re.compile(r"\bfiles\s{0,2}=|sendDocument|-F\s{0,3}[\"']?\w{1,20}=@|--upload-file|\s-T\s|createReadStream|\bopen\(")
_WHOAMI = re.compile(r"\bos\.(?:hostname|userInfo|homedir)\(|\bgethostname\(|\bgetuser\(|\bplatform\.node\(|"
                     r"\$\((?:hostname|whoami)|\bwhoami\b")

_KNOWN_INSTALLERS = (
    "sh.rustup.rs/", "static.rust-lang.org/rustup", "astral.sh/", "get.docker.com/", "bun.sh/install",
    "bun.com/install", "deno.land/", "get.pnpm.io/", "install.python-poetry.org/", "deb.nodesource.com/",
    "rpm.nodesource.com/", "raw.githubusercontent.com/nvm-sh/nvm/", "raw.githubusercontent.com/Homebrew/install/",
    "raw.githubusercontent.com/ohmyzsh/ohmyzsh/", "raw.githubusercontent.com/helm/helm/",
    "raw.githubusercontent.com/golangci/golangci-lint/", "get.helm.sh/", "get.k3s.io/", "claude.ai/install",
    "ollama.com/install", "fnm.vercel.app/", "get.volta.sh/", "mise.run/", "starship.rs/install",
    "nixos.org/nix/install", "install.determinate.systems/", "bootstrap.pypa.io/", "pyenv.run/",
    "get.sdkman.io/", "yarnpkg.com/install", "opencode.ai/install")
_THROWAWAY = ("pastebin.com", "paste.ee", "hastebin.com", "bit.ly", "tinyurl.com", "transfer.sh", "ix.io", "0x0.st",
              "ngrok.io", "ngrok-free.app", "trycloudflare.com", "cdn.discordapp.com", "webhook.site")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _under(host: str, domains: Tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def origin(text: str) -> str:
    """'known', 'local', 'suspicious' or 'unknown', judged by the least trusted URL."""
    ranks = []
    for url in _URL.findall(text)[:20]:
        host = _host(url)
        scheme, _, rest = url.partition("://")
        rest = rest if "/" in rest else rest + "/"
        if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
            ranks.append("local")
        elif re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) or _under(host, _THROWAWAY) or scheme.lower() == "http":
            return "suspicious"
        elif "@" not in rest.split("/")[0] and rest.startswith(_KNOWN_INSTALLERS):
            ranks.append("known")
        else:
            ranks.append("unknown")
    if not ranks or "unknown" in ranks:
        return "unknown"
    return "known" if "known" in ranks else "local"


# -- wording --------------------------------------------------------------------------------
class Rule(NamedTuple):
    id: str
    topic: str
    category: str
    title: str
    observed: str
    why: str
    action: str
    uncertainty: str = "GhostScan read the code but did not run it, so it cannot say when this line is reached."


_ASK = "Ask the author why this is needed, or have someone technical read the line, before you install."
RULES: Dict[str, Rule] = {
    "download": Rule(
        "GS-CODE-001", "download-exec", "behavior", "Downloads a script and runs it immediately",
        "A line fetches something from the internet and runs it in the same step.",
        "Whoever controls that web address decides what runs on your computer, and it can change at any time.",
        "Check that the address belongs to a project you trust. Do not run this file until you have.",
        "The downloaded script is not part of this project, so GhostScan could not inspect it."),
    "decode": Rule(
        "GS-CODE-002", "obfuscation", "behavior", "Unscrambles hidden code and runs it",
        "Encoded text is decoded and then run as a program.",
        "Encoding hides what the code does from anyone reading it. Honest projects rarely need that.", _ASK,
        "The hidden part was not decoded, so what it does is unknown."),
    "reverse": Rule(
        "GS-CODE-003", "reverse-shell", "behavior", "Gives someone else remote control of the computer",
        "The code connects a command shell to a network connection.",
        "Someone on the other end could type commands on your computer.",
        "Do not run this unless it is a security training tool you chose on purpose."),
    "secrets_sent": Rule(
        "GS-CODE-004", "credential-access", "behavior", "Reads private logins and sends data out",
        "The same file reads %s and makes an outgoing web request.",
        "This is how passwords and keys get stolen.",
        "Do not install or run this. If you already did, change the affected passwords and keys."),
    "secrets_read": Rule(
        "GS-CODE-005", "credential-access", "privacy", "Reads private login data",
        "The code refers to %s.",
        "Few programs need this. It is expected in a password, wallet or browser tool, not elsewhere.", _ASK),
    "env_sent": Rule(
        "GS-CODE-006", "exfiltration", "behavior", "Sends your environment settings to another computer",
        "The code collects all environment variables and makes an outgoing web request.",
        "Environment variables often hold passwords and API keys.",
        "Do not install or run this until the author explains it."),
    "collector": Rule(
        "GS-CODE-007", "exfiltration", "behavior", "Sends data to an anonymous drop address",
        "The code contacts a fixed chat webhook or a request-collecting site.",
        "These addresses are easy to set up without an identity and are often used to receive stolen data.", _ASK),
    "autostart": Rule(
        "GS-CODE-008", "persistence", "behavior", "Sets itself to start automatically",
        "The code adds a login item, scheduled task or similar entry.",
        "The program keeps running after a restart, even if you forget about it.",
        "Expected for background apps. Otherwise ask why, and how to remove it."),
    "shell_rc": Rule(
        "GS-CODE-009", "persistence", "behavior", "Changes your terminal startup file",
        "The script adds a line to a file such as .zshrc or .bashrc.",
        "That line runs every time you open a terminal. Installers often do this to make a command available.",
        "Check the added line afterwards, and remove it if you uninstall."),
    "guard_off": Rule(
        "GS-CODE-010", "security-bypass", "behavior", "Turns off a security protection",
        "The code switches off a built-in protection such as Gatekeeper, Defender or the firewall.",
        "Your computer would be less protected against everything, not only this program.",
        "Do not run this. Ask for a version that works with the protection on."),
    "quarantine": Rule(
        "GS-CODE-011", "security-bypass", "behavior", "Skips the macOS check on downloaded apps",
        "The code removes the mark macOS puts on downloaded files.",
        "macOS then opens the app without its usual safety check. Small unsigned apps often do this.",
        "Only accept this if you trust the author."),
    "history": Rule(
        "GS-CODE-012", "security-bypass", "behavior", "Hides its commands from your terminal history",
        "The script turns off or clears the record of commands.",
        "Honest installers rarely need to hide what they did.", _ASK),
    "miner": Rule(
        "GS-CODE-013", "miner", "behavior", "Contains cryptocurrency mining",
        "The code refers to a mining program or mining server.",
        "Mining uses your computer and electricity to earn money for someone else.",
        "Do not run this unless you came here for a mining program."),
    "obfuscated": Rule(
        "GS-CODE-014", "obfuscation", "behavior", "Code was deliberately made unreadable",
        "A file contains code with scrambled names packed into very long lines.",
        "This is different from normal compression. It exists to stop people from reading the code.", _ASK,
        "GhostScan cannot tell what scrambled code does."),
    "pushed_aside": Rule(
        "GS-CODE-015", "obfuscation", "behavior", "Code is hidden far off the side of the screen",
        "A line has hundreds of spaces followed by more code.",
        "Someone reading the file would not see that code. This is a known trick.", _ASK),
    "invisible": Rule(
        "GS-CODE-016", "hidden-text", "behavior", "Invisible characters hidden inside code",
        "A source file contains a long run of characters that do not show on screen.",
        "Invisible characters can carry hidden instructions or programs.",
        "Do not run this until someone technical has looked at the file."),
    "remote_eval": Rule(
        "GS-CODE-017", "download-exec", "behavior", "Runs code it receives from the internet",
        "The code fetches text from a web address and runs it as a program.",
        "Whoever controls that address decides what runs on your computer.", _ASK,
        "The downloaded code is not part of this project, so GhostScan could not inspect it."),
    "overloaded": Rule(
        "GS-CODE-018", "obfuscation", "behavior", "A file could not be checked completely",
        "A file contains an unusual amount of commands or run-this-text calls, more than GhostScan follows.",
        "Filling a file with harmless-looking lines is one way to bury a harmful one.", _ASK,
        "The part that was not checked is unknown."),
    "written_down": Rule(
        "GS-CODE-090", "", "behavior", "Mentions a risky command as text",
        "A risky command appears inside a message, list or example. It does not appear to be run.",
        "Common in security tools and help messages.",
        "No action needed unless something else in this report looks wrong.",
        "GhostScan may have missed a place where this text is used."),
}


class Hit(NamedTuple):
    pos: int
    role: str
    detail: str = ""


def _finding(key: str, severity: str, confidence: str, rel: str, source: Source, pos: int,
             context: str, detail: str = "") -> m.Finding:
    rule = RULES[key]
    observed = rule.observed % detail if "%s" in rule.observed else rule.observed
    if context == AUTO:
        observed += " This runs during install, without asking."
    return m.Finding(
        rule.id, rule.title, severity, confidence, rule.category, observed, rule.why, rule.action,
        rule.uncertainty, rule.topic, rel, source.line(pos), source.snippet(pos))


# -- the analysis ------------------------------------------------------------------------------
def _any(tokens: Tuple[bytes, ...], low: bytes) -> bool:
    for token in tokens:
        if token in low:
            return True
    return False


_SINK_TOKENS = (b"eval(", b"eval (", b"exec(", b"exec (", b"new function", b"context(", b"os.system", b"popen",
                b"subprocess", b"child_process", b"execsync", b"spawnsync", b"passthru")
_DECODER_TOKENS = (b"b64", b"base64", b"decode64", b"b32decode", b"b85decode", b"a85decode", b"b16decode", b"gzinflate", b"gzuncompress",
                   b"rot13", b"atob", b"fromcharcode", b"marshal", b"decompress", b"fromhex", b"unhexlify", b"'hex'", b'"hex"', b"codecs.decode",
                   b'("\\x', b"('\\x", b'(b"\\x', b"(b'\\x")
_FETCH_TOKENS = (b"requests.", b"urlopen", b"httpx.", b"fetch(", b"axios", b"http.get", b"https.get",
                 b"file_get_contents")
_SEND_TOKENS = _FETCH_TOKENS + (b".post(", b".put(", b".request(", b"curl", b"wget", b"sendbeacon", b"upload",
                                b"nc ", b"-method")
_SPACES = b" " * 200
_VARIATION = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef\U000e0020-\U000e007f\u200b-\u200d\u2060-\u2064]{40}")
_INVISIBLE_TOKENS = (b"\xf3\xa0", b"\xef\xb8\x80", b"\xef\xb8\x81", b"\xe2\x80\x8b\xe2\x80", b"\xe2\x80\x8c\xe2\x80")


def suspects(data: bytes) -> Set[str]:
    """Which pattern groups are worth a regex, from plain substrings."""
    low = data.lower()
    found = {key for key, (tokens, _) in _COMMANDS.items() if _any(tokens, low)}
    if (_any(_SINK_TOKENS, low) or b"Function(" in data) and (_any(_DECODER_TOKENS, low) or _any(_FETCH_TOKENS, low)):
        found.add("sinks")
    if _any(_SECRET_TOKENS, low):
        found.add("secrets")
    if b"os.environ" in low or b"process.env" in low or b"printenv" in low or b"env |" in low or b"env)" in low:
        if _any(_SEND_TOKENS, low):
            found.add("env")
    if _any(_HOOK_TOKENS, low):
        found.add("hooks")
    if b"socket" in low and b"dup2" in low:
        found.add("socket_shell")
    elif b".stdin" in low and b"net" in low and b"spawn" in low and b"pipe(" in low:
        found.add("socket_shell")
    elif b"tcpclient" in low and (b"iex" in low or b"invoke-expression" in low):
        found.add("socket_shell")
    if low.count(b"_0x") > 40:
        found.add("scrambled")
    if _SPACES in low:
        found.add("spaces")
    if _any(_INVISIBLE_TOKENS, low):
        found.add("invisible")
    if (b"currentversion" in low and b"setvalueex" in low) or (b"launchagents" in low and b"write" in low):
        found.add("autostart_code")
    return found


def _command_hits(source: Source, keys: Set[str]) -> Dict[str, List[Hit]]:
    hits: Dict[str, List[Hit]] = {}
    for key, (words, pattern) in _COMMANDS.items():
        if key not in keys:
            continue
        running = 0
        for index, f in enumerate(source.find(words, pattern)):
            if index >= _MAX_HITS:             # padding with harmless mentions must not hide a real one
                source.capped = True
                break
            role = source.role(f.start())
            running += role == "run"
            if role != "ignore":
                hits.setdefault(key, []).append(Hit(f.start(), role, source.line_text(f.start())[0]))
            if running >= 5:
                break
    return hits


def _starting_at(text: str, words: Tuple[str, ...], pattern: "re.Pattern[str]") -> Iterator["re.Match[str]"]:
    """Matches of pattern that begin with one of `words`; much faster than a regex search."""
    for word in words:
        at = text.find(word)
        while at >= 0:
            found = pattern.match(text, at)
            if found:
                yield found
            at = text.find(word, at + len(word))


def _sink_hits(source: Source) -> Iterator[Tuple[str, str, Hit]]:
    """(rule, 'literal' | 'clear' | 'other' | 'near', hit) for run-this-text calls fed by a decoder or a download."""
    text = source.text
    for kind, words, pattern in (("code", _SINK_WORDS, _SINK), ("shell", _SHELL_WORDS, _SHELL_SINK)):
        for index, f in enumerate(_starting_at(text, words, pattern)):
            if index >= _MAX_SINKS:
                source.capped = True
                break
            args = source.arguments(f.end() - 1)
            if not args.strip():
                continue
            full = source.resolve(args, f.start()) if index < 60 else args
            decoder = _DECODER.search(full) if kind == "code" else _CLEAR_DECODER.search(args)
            escaped = kind == "code" and _ESCAPED.search(args)
            fetched = kind == "code" and _FETCHER.search(full)
            if not (decoder or escaped or fetched):
                if kind == "code" and _near_fetch(source, f.start(), args):
                    role = source.role(f.start())
                    if role == "run":
                        yield "remote_eval", "near", Hit(f.start(), role)
                continue
            role = source.role(f.start())
            if role == "ignore":
                continue
            if decoder or escaped:
                several = len(set(_DECODER.findall(full))) > 1
                literal = escaped or _BLOB.search(full) or several or fetched
                kind_of = "literal" if literal else "clear" if _CLEAR_DECODER.search(full) else "other"
                yield "decode", kind_of, Hit(f.start(), role)
            else:
                yield "remote_eval", "other", Hit(f.start(), role)


_MAX_HITS = 1000
_MAX_SINKS = 1200
_CALLBACK = re.compile(r"(?:^|\.)(?:then|get|request|fetch|post|on)$")


def _near_fetch(source: Source, pos: int, args: str) -> bool:
    """fetch(url).then(r => eval(r.data)): the value arrives as a callback argument."""
    if not re.match(r"\s{0,3}[A-Za-z_$][\w$.]{0,60}\s{0,3}$", args):
        return False
    if source.lang != CLIKE or not any(_CALLBACK.search(name) for name in source.callers(pos)):
        return False
    line, _ = source.line_text(pos)
    return len(line) < 600 and bool(_FETCHER.search(source.text, max(0, pos - 250), pos))


def _sends(source: Source) -> List[Tuple[int, str]]:
    """(position, resolved arguments) of outgoing requests that carry something along."""
    out: List[Tuple[int, str]] = []
    if source.lang in (SHELL, POWERSHELL):
        for f in islice(source.find(_SEND_SHELL_WORDS, _SEND_SHELL), 100):
            if source.role(f.start()) == "run":
                line, _ = source.line_text(f.start())
                out.append((f.start(), _shell_resolve(source, line)))
        return out
    for f in islice(source.find(_SEND_WORDS, _SEND), 100):
        args = source.arguments(f.end() - 1)
        if _SENDS_BODY.search(f.group(0) + args) and source.role(f.start()) == "run":
            out.append((f.start(), source.resolve(args, f.start())))
    for f in islice(source.find(_SEND_SHELL_WORDS, _SEND_SHELL), 100):
        if source.role(f.start()) == "run":
            out.append((f.start(), f.group(0)))
    return out


def _shell_resolve(source: Source, line: str) -> str:
    out = [line]
    for name in islice(re.findall(r"\$\{?([A-Za-z_]\w{0,40})", line), 10):
        out += re.findall(r"(?m)^\s*(?:export\s+|local\s+)?%s=([^\n]{1,400})" % re.escape(name), source.text)[:4]
    return "\n".join(out)


def _secret_hits(source: Source) -> Dict[str, Tuple[int, bool]]:
    """What private data is mentioned: name -> (position, is it opened right there?)."""
    found: Dict[str, Tuple[int, bool]] = {}
    for name, pattern in _SECRET_FILES.items():
        for f in islice(source.find(_SECRET_TOKENS, pattern), _MAX_HITS):
            if source.text[f.start() - 1:f.start()] == "\\":     # an escaped dot: a signature
                continue
            opened = _opens(source, f.start())
            if opened is None:
                continue
            if name not in found or (opened and not found[name][1]):
                found[name] = (f.start(), opened)
    return found


def _opens(source: Source, pos: int) -> Optional[bool]:
    line, at = source.line_text(pos)
    if source.lang in (SHELL, POWERSHELL):
        role = source.role(pos)
        if role == "ignore" or _SAYS.match(line) and not line.lstrip().startswith("cat"):
            return None
        return bool(_READ_SHELL.search(line[:at + 12]))
    span = source._find_span(pos)
    if span is None:
        return False
    if span[2] in "cr" or _REGEX_SYNTAX.search(source.text[span[0]:span[1]][:2000]):
        return None
    if span[1] - span[0] > 300 and source.text[span[0]:span[0] + 3] in ('"""', "'''"):
        return None                                           # a docstring
    if source.runs_string(span[0]) or any(_READ_CALL.search(c) for c in source.callers(span[0])):
        return True
    after = source.text[span[1]:span[1] + 80]
    if re.match(r"[)\s\"'\w,]{0,40}\.(?:read|open)", after):
        return True
    assigned = re.match(r"\s*(?:const|let|var|final|auto)?\s*([A-Za-z_]\w*)\s*(?::[^=\n]{1,40})?=(?!=)", line)
    if not assigned:
        return False
    if source._read_names is None:
        names: Set[str] = set()
        for f in islice(_READ_USE.finditer(source.text), 20_000):
            names.update(_IDENT.findall(f.group(1) or f.group(2) or ""))
        source._read_names = names
    return assigned.group(1) in source._read_names


def _socket_shell(source: Source) -> Optional[int]:
    text = source.text
    if source.lang == PYTHON:
        dup = [f.start() for f in islice(re.finditer(r"\bdup2\(\s{0,3}\w{1,30}\.fileno\(\)", text), 6)]
        shell = re.search(r"[\"'](?:/bin/|/usr/bin/)?(?:ba|z)?sh[\"']|cmd\.exe|\bpty\.spawn\(", text)
        if len(dup) > 1 and shell and re.search(r"\bsocket\.socket\(|\bcreate_connection\(", text) \
                and source.role(dup[0]) == "run":
            return dup[0]
        return None
    spawn = re.search(r"\bspawn\(\s{0,3}[\"'](?:/bin/|/usr/bin/)?(?:(?:ba|z)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)[\"']", text)
    connect = re.search(r"\bnet\.(?:connect|createConnection|Socket)\s{0,3}\(", text)
    if spawn and connect and re.search(r"\.pipe\(\s{0,3}\w{1,30}\.stdin", text) and source.role(spawn.start()) == "run":
        return spawn.start()
    if source.lang == POWERSHELL:
        client = re.search(r"Net\.Sockets\.TCPClient", text, re.I)
        if client and re.search(r"GetStream", text, re.I) and re.search(r"\b(?:iex|invoke-expression)\b", text, re.I) \
                and source.role(client.start()) == "run":
            return client.start()
    return None


def _scrambled(source: Source) -> Optional[Tuple[int, bool]]:
    """(position, does it also reach for the system?) for _0x-style obfuscation, not minification."""
    names = re.compile(r"_0x[0-9a-f]{3,8}\b")
    for f in re.finditer(r"[^\n]{1000,}", source.text):
        sample = f.group(0)[:200_000]
        found = names.findall(sample)
        if len(found) > 40 and len(set(found)) > 10:
            return f.start(), bool(re.search(r"child_process|\beval\b|\brequire\b|process\[|\bexec", source.text))
    found = names.findall(source.text[:400_000])
    if len(found) > 200 and len(set(found)) > 40:
        first = names.search(source.text)
        return first.start(), "child_process" in source.text
    return None


def _pushed_aside(source: Source) -> Optional[int]:
    if source.lang not in (PYTHON, CLIKE):
        return None
    for f in islice(re.finditer(r"[^\s\n][ \t]{200,}(?=\S)", source.text), 500):
        rest, at = source.line_text(f.end())
        if re.search(r"\b(?:eval|exec|require|import|global|fetch|Function|process|child_process|atob|__import__)\b",
                     rest[at:]) and source.role(f.end()) == "run":
            return f.end()
    return None


_BASE = {   # severity and confidence when the line really runs: (in the project, in an installer, automatic)
    "decode": (("high", "medium"), ("high", "medium"), ("critical", "high")),
    "reverse": (("critical", "medium"), ("critical", "medium"), ("critical", "high")),
    "guard_off": (("high", "medium"), ("high", "medium"), ("critical", "medium")),
    "quarantine": (("medium", "medium"), ("medium", "medium"), ("high", "medium")),
    "history": (("medium", "medium"), ("medium", "medium"), ("high", "medium")),
    "autostart": (("medium", "medium"), ("medium", "medium"), ("high", "medium")),
    "shell_rc": (("low", "medium"), ("low", "medium"), ("medium", "medium")),
    "miner": (("high", "medium"), ("high", "medium"), ("critical", "medium")),
}
_CONTEXTS = (SOURCE, SCRIPT, AUTO)


def _download_grade(line: str, context: str) -> Tuple[str, str]:
    where = origin(line)
    if where in ("known", "local"):
        return ("medium", "medium") if context == AUTO and where == "known" else ("low", "medium")
    if context == AUTO:
        return ("critical", "medium") if where == "suspicious" else ("high", "high")
    return ("high", "medium") if where == "suspicious" else ("medium", "medium")


def inspect(data: bytes, rel: str, lang: str, context: str = SOURCE,
            low_weight: bool = False) -> List[m.Finding]:
    """Findings for one file or one command. Never raises on odd input."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" in data:
        data = decode(data).encode("utf-8", "replace")
    keys = suspects(data)
    if not keys:
        return []
    source = Source(decode(data), lang)
    out: List[m.Finding] = []
    mentions: List[int] = []

    def add(key: str, severity: str, confidence: str, pos: int, detail: str = "") -> None:
        if sum(1 for f in out if f.rule == RULES[key].id) < 5:
            out.append(_finding(key, severity, confidence, rel, source, pos, context, detail))

    commands = _command_hits(source, keys)
    dangerous = any(h.role == "run" for k in ("download", "decode") for h in commands.get(k, []))
    for key, hits in commands.items():
        for hit in hits:
            if hit.role != "run":
                mentions.append(hit.pos)
                continue
            if key == "download":
                severity, confidence = _download_grade(hit.detail, context)
            else:
                severity, confidence = _BASE[key][_CONTEXTS.index(context)]
                if key == "autostart" and dangerous:
                    severity = "high"
                if key == "shell_rc" and re.search(r"curl|wget|base64|nohup|/dev/tcp|python\d?\s+-c", hit.detail):
                    severity = "high"
            add(key, severity, confidence, hit.pos)

    if "sinks" in keys:
        for key, kind, hit in _sink_hits(source):
            if hit.role != "run":
                mentions.append(hit.pos)
            elif kind == "near":
                add(key, "high", "medium" if context == AUTO else "low", hit.pos)
            elif kind == "literal" or key == "remote_eval":
                add(key, "critical" if context == AUTO else "high", "medium", hit.pos)
            elif kind == "clear":
                add(key, "high" if context == AUTO else "medium", "medium", hit.pos)
            else:       # compiled Python or unpacked data: import tools do this honestly
                add(key, "medium" if context == AUTO else "low", "low", hit.pos)

    if keys & {"secrets", "env", "hooks"}:
        _data_theft(source, keys, context, add)
    if "socket_shell" in keys:
        pos = _socket_shell(source)
        if pos is not None:
            add("reverse", "critical", "medium", pos)
    if "autostart_code" in keys and not commands.get("autostart"):
        pos = _autostart_code(source)
        if pos is not None:
            add("autostart", "high" if context == AUTO else "medium", "medium", pos)
    if "scrambled" in keys:
        found = _scrambled(source)
        if found:
            add("obfuscated", "high" if found[1] or context == AUTO else "medium", "medium", found[0])
    if "spaces" in keys:
        pos = _pushed_aside(source)
        if pos is not None:
            add("pushed_aside", "high", "medium", pos)
    if "invisible" in keys:
        found = _VARIATION.search(source.text)
        if found:
            add("invisible", "high", "medium", found.start())

    if source.capped and not any(f.severity in ("critical", "high") for f in out):
        add("overloaded", "medium", "medium", 0)
    if mentions and not low_weight:
        add("written_down", "low", "low", min(mentions))
    if low_weight and context == SOURCE:
        for f in out:
            f.severity, f.confidence = "low", "low"
            f.uncertainty = "This is in documentation, tests or samples, which normally do not run."
    return out


def _autostart_code(source: Source) -> Optional[int]:
    text = source.text
    for found in (re.search(r"CurrentVersion\\{1,4}Run\b", text), re.search(r"Library%sLaunch(?:Agents|Daemons)" % _SLASH, text)):
        if found and source.role(found.start()) != "ignore" and re.search(
                r"\bSetValueEx\(|\bwrite(?:_text|_bytes|FileSync|File)?\(|\bcopy(?:file|FileSync)?\(", text):
            return found.start()
    return None


def _data_theft(source: Source, keys: Set[str], context: str, add) -> None:
    sends = _sends(source)
    secrets = _secret_hits(source) if "secrets" in keys else {}
    private = [n for n in secrets if n in _ALWAYS_PRIVATE]
    sent = False
    if secrets and sends:
        linked = [(pos, name) for pos, args in sends for name in secrets if _SECRET_FILES[name].search(args)]
        foreign = [h for _, args in sends for h in map(_host, _URL.findall(args))
                   if h and h not in ("localhost", "127.0.0.1")
                   and not any(_under(h, _VENDOR.get(n, ())) for n in secrets)]
        name = private[0] if private else sorted(secrets)[0]
        pos, opened = secrets[name]
        opened = opened or any(o for _, o in secrets.values())
        serious = bool(private) or len(secrets) > 1
        if linked and (foreign or private):
            sent = True
            add("secrets_sent", "critical", "medium", secrets[linked[0][1]][0], linked[0][1])
        elif opened and (foreign or context == AUTO):
            sent = True
            add("secrets_sent", "critical" if serious or context == AUTO else "high", "medium", pos, name)
        elif foreign and serious or opened and private:
            sent = True
            add("secrets_sent", "high", "low", pos, name)
    if not sent:
        for name in private:
            pos, opened = secrets[name]
            if opened and name in _RARELY_READ:
                add("secrets_read", "high" if context == AUTO else "medium", "medium", pos, name)
            elif opened:
                add("secrets_read", "medium" if context == AUTO else "low", "low", pos, name)

    hook = next((f for p in (_COLLECTOR, _CHAT_HOOK) for f in islice(p.finditer(source.text), 500)
                 if source.text[f.start() - 1:f.start()] != "\\"
                 and _hook_in_use(source, f.start())), None) if "hooks" in keys else None
    env = [pos for pos, args in sends if _WHOLE_ENV.search(_CHILD_ENV.sub(" ", args))]
    dump = _ENV_DUMP.search(source.text)
    if env and source.role(env[0]) == "run":
        add("env_sent", "critical", "medium", env[0])
    elif dump and sends and source.role(dump.start()) == "run":
        add("env_sent", "critical" if hook or context == AUTO else "medium", "medium" if hook or context == AUTO else "low",
            dump.start())
    if hook:
        collector = bool(_COLLECTOR.match(source.text, hook.start()))
        carries = any(_FILE_UPLOAD.search(args) or _WHOAMI.search(args) for _, args in sends)
        if sends and (carries or secrets or env or dump):
            add("collector", "critical" if secrets or env or dump else "high", "medium", hook.start())
        elif sends and collector or context == AUTO or source.lang == SHELL and source.role(hook.start()) == "run":
            add("collector", "high" if context == AUTO else "medium", "medium", hook.start())
        else:
            add("collector", "low", "low", hook.start())


def _hook_in_use(source: Source, pos: int) -> bool:
    if source.lang in (SHELL, POWERSHELL):
        return source.role(pos) != "ignore"
    span = source._find_span(pos)
    if span and source.text.startswith(('"""', "'''"), span[0]) and not source.runs_string(span[0]):
        return False                                          # documentation
    return bool(span) and span[2] == "s" and not _REGEX_SYNTAX.search(source.text[span[0]:span[1]][:2000])


class CodeCheck(Engine):
    id = "ghost.code"
    name = "Risky code"
    capability = "Suspicious behavior in source code"
    limitations = (
        "Looks for known risky patterns. New or well-hidden tricks can be missed.",)

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        tree = ctx.tree
        for index, entry in enumerate(tree.files):
            if index % 64 == 0 and ctx.expired():
                result.status = m.INCONCLUSIVE
                result.note = "stopped early: time budget used up"
                return
            # A null byte or a leading "MZ" makes a script look binary, so the extension wins.
            if entry.ext in _BY_EXT or (not entry.ext and not entry.binary and entry.size > 2):
                data = tree.data(entry)
                lang = language(entry, data[:100])
                if not lang:
                    continue
                result.files_applicable += 1
                if not data and entry.size:
                    continue
                result.findings += inspect(data, entry.rel, lang, SOURCE, entry.low_weight)
                result.files_examined += 1
            elif entry.ext in (".md", ".rst", ".txt") and "/" not in entry.rel and _README.match(entry.name):
                self._readme(tree.data(entry), entry.rel, result)
        if not result.files_applicable:
            result.note = "no source code or scripts found"

    @staticmethod
    def _readme(data: bytes, rel: str, result: m.EngineResult) -> None:
        if b"curl" not in data and b"wget" not in data and b"iex" not in data:
            return
        source = Source(decode(data), SHELL)
        found = _COMMANDS["download"][1].search(source.text)
        if found:
            result.findings.append(m.Finding(
                "GS-CODE-091", "The instructions tell you to run a script from the internet", "info", "medium",
                "behavior", "The setup instructions include a command that downloads a script and runs it at once.",
                "Common, but the script can change at any time and was not part of this review.",
                "Open the web address first and check that it belongs to the project.",
                "The downloaded script was not inspected.", "", rel, source.line(found.start()),
                source.snippet(found.start())))
