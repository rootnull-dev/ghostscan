"""What runs by itself when someone installs this, and what those files do.

Commands that a package manager starts are split into words the way a shell would, without
running anything, and followed into the files they name. Those files get full weight wherever
they live and whatever they are called, because they run. A step that cannot be followed is
reported rather than passed over.
"""
from __future__ import annotations

import ast
import fnmatch
import json
import os
import posixpath
import re
import warnings
from itertools import islice
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from .. import model as m
from ..engine import Context, Engine
from ..walk import SKIP_DIRS, Entry
from .code import AUTO, CLIKE, POWERSHELL, PYTHON, SCRIPT, SHELL, Source, decode, inspect, language

# Everything npm, yarn, pnpm or bun starts for an install inside a checkout.
_LIFECYCLE = ("pnpm:devPreinstall", "preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare",
              "postprepare", "prepack", "postpack", "dependencies")
_COMPOSER_EVENTS = ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump",
                    "post-autoload-dump", "post-root-package-install", "post-create-project-cmd", "pre-package-install",
                    "post-package-install", "pre-operations-exec", "init", "command")
_MAX_FOLLOWED = 300
_MAX_DEPTH = 8
_MAX_COMMAND = 20_000
_MAX_NAMES = 2000                # files or commands followed from one file
_MAX_PYTHON = 300_000

_ROUTINE = set("""husky tsc vue-tsc node-gyp node-gyp-build node-pre-gyp prebuild-install prebuildify prebuild patch-package lefthook
simple-git-hooks yorkie rimraf del del-cli shx eslint prettier biome rollup webpack vite vitest esbuild babel swc tsup tsdown unbuild
microbundle gulp grunt cmake cmake-js is-ci opencollective opencollective-postinstall bob ngc ng nuxt nuxi next svelte-kit astro
prisma electron-builder electron-rebuild install-electron install-app-deps jest mocha ava tape napi cargo rustc go echo printf exit true
false cd pushd popd mkdir rm rmdir cp mv ln ls chmod touch cat test [ [[ : sleep date grep egrep sed awk head tail tr sort wc cut
which where command type set unset export read shift return local declare trap wait kill basename dirname pwd tshy ts-scripts
not-in-publish in-publish safe-publish-latest playwright git hg ncc cpx cpy copyfiles mkdirp ncp only-allow check-node-version
bower typings lint-staged commitlint changeset semantic-release np standard xo tslint stylelint sass less postcss tailwindcss browserify
uglifyjs terser gcc g++ cc clang clang++ make ninja meson docker brew apt apt-get dnf yum apk pacman pip pip3 uv poetry bundle gem composer
artisan phpunit dotnet mvn gradle java javac pkg-config python-config install strip codesign xcodebuild swift tar unzip gzip gunzip zip diff
patch done fi esac then else do in { } ( )""".split())
_INTERPRETERS = {
    "node": CLIKE, "nodejs": CLIKE, "ts-node": CLIKE, "ts-node-esm": CLIKE, "tsx": CLIKE, "babel-node": CLIKE, "esno": CLIKE,
    "jiti": CLIKE, "electron": CLIKE, "deno": CLIKE, "coffee": CLIKE, "php": CLIKE, "lua": CLIKE, "python": PYTHON, "python2": PYTHON,
    "python3": PYTHON, "py": PYTHON, "pypy": PYTHON, "pypy3": PYTHON, "ruby": PYTHON, "perl": PYTHON, "sh": SHELL, "bash": SHELL, "zsh": SHELL,
    "dash": SHELL, "ksh": SHELL, "ash": SHELL, "fish": SHELL, "osascript": SHELL, "expect": SHELL, "tclsh": SHELL, "Rscript": SHELL,
    "pwsh": POWERSHELL, "powershell": POWERSHELL}
_SHELLS = (SHELL, POWERSHELL)
_WRAPPERS = {"sudo", "env", "exec", "time", "nohup", "command", "builtin", "cross-env", "cross-env-shell", "dotenv", "nice", "then",
             "else", "do", "if", "elif", "while", "until", "!", "{", "(", "xvfb-run", "shx", "dotenvx", "stdbuf", "setsid", "caffeinate"}
_FETCHERS = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "bitsadmin", "certutil", "aria2c"}
_MANAGERS = {"npm", "yarn", "pnpm", "bun", "yarnpkg"}
_LAUNCHERS = {"npx", "bunx", "pnpx", "yarnx"}
_RUN_MANY = {"run-s", "run-p", "npm-run-all", "npm-run-all2", "npm-run-all-next"}
_RUN_EVERYWHERE = {"lerna", "turbo", "nx", "wsrun", "ultra", "rush", "wireit", "oao"}
_SAFE_PROGRAMS = {
    "git", "hg", "gcc", "g++", "cc", "clang", "clang++", "cl", "make", "cmake", "ninja", "meson", "cargo", "rustc", "npm",
    "npx", "yarn", "pnpm", "node", "pkg-config", "nvcc", "llvm-config", "sw_vers", "uname", "xcrun", "xcodebuild", "ldconfig",
    "ldd", "which", "where", "swig", "cython", "protoc", "gfortran", "brew", "sysctl", "lsb_release", "dpkg",
    "dpkg-architecture", "sdl2-config", "mysql_config", "pg_config", "nc-config", "gdal-config", "gsl-config", "icu-config",
    "python-config", "python3-config", "xml2-config", "xslt-config", "curl-config", "krb5-config", "nvidia-smi", "java",
    "javac", "mvn", "gradle", "go", "tar", "install_name_tool", "otool", "strip", "patchelf", "pytest", "twine", "sphinx-build",
}

_INLINE_RISK = re.compile(r"\beval\b|Function\s{0,2}\(|\batob\b|base64|\bhttps?\b|child_process|\bfetch\b|"
                          r"urllib|requests\.|subprocess|os\.system|\bexec\b|\bsocket\b")
_FETCHES = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|bitsadmin|certutil)\b", re.I)
_NET_CODE = re.compile(
    r"\bhttps?\s{0,60}\.(?:get|request)\s{0,3}\(|(?<![\w$.])fetch\s{0,3}\(|\baxios\b|\bgot\s{0,3}\(|\brequests\.\w{3,8}\s{0,3}\(|"
    r"\burlopen\s{0,3}\(|\burlretrieve\s{0,3}\(|\bnode-fetch\b|\b(?:reqwest|ureq|attohttpc|TcpStream)::|\bNet::HTTP\b|\bURI\.open\b|"
    r"\bCommand::new\(\s{0,3}\"(?:curl|wget)\"|[\"'](?:curl|wget)[\"' ]")
_RUN_CODE = re.compile(r"\bchild_process\b|\bsubprocess\.|\bos\.(?:system|popen|exec\w{1,3}|spawn\w{1,3})\s{0,3}\(|"
                       r"\bchmod(?:Sync)?\s{0,3}\(|\bexeca\b|\bCommand::new\(|\bsystem\s{0,3}\(")
_COMPUTER = re.compile(r"\bos\.(?:hostname|userInfo|networkInterfaces)\s{0,3}\(|\bgethostname\s{0,3}\(|\bgetuser\s{0,3}\(|"
                       r"\bplatform\.node\s{0,3}\(|\$\((?:hostname|whoami)\)|\bwhoami\b")
_PTH_RISK = re.compile(r"\bexec\b|\beval\b|base64|subprocess|urllib|requests|socket|os\.system|__import__\([\"'](?:os|base64|zlib)")
_SETUPTOOLS_PTH = re.compile(       # shipped by setuptools itself, word for word
    r"^import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os\.environ\.get\(var, '(?:local|stdlib)'\) == 'local'; "
    r"enabled and __import__\('_distutils_hack'\)(?:\.add_shim\(\))?; ?$")
_INSTALLER = re.compile(r"^(?:install|setup|bootstrap|get|installer|quickstart)(?:[-_.][\w.-]{0,30})?$", re.I)
_DATA_FILE = re.compile(r"\.(?:d\.ts|json|md|txt|css|map|html)$", re.I)
# A path that is only mentioned, not run. When a program runs one of these it is followed all the same.
_SETTINGS_FILE = re.compile(r"\.(?:toml|ya?ml|ini|cfg|lock|csv|xml|svg|png|jpe?g|gif|webp|ico|woff2?|ttf)$", re.I)
_TOOL_CONFIG = re.compile(r"^(?:gulpfile|gruntfile)\.[\w.]{2,12}$|^(rollup|webpack|vite|vitest|babel|eslint|jest|tsup|tsdown|build|postcss|"
                          r"tailwind|next|nuxt|svelte|astro|prettier|commitlint)\.config\.\w{2,4}$", re.I)


_ORDINARY_TOOL = re.compile(r"^/(?:\.bin/[\w.-]{1,80}|(?:bin|Scripts)/(?:python[\d.]*|pip[\d.]*|activate)(?:\.exe)?)$")
_MAKES_VENV = re.compile(r"(?:-m[\"', ]{1,5}venv|\bvirtualenv|\buv[\"', ]{1,5}(?:venv|sync))\b([^\n;&|]{0,120})")


# -- splitting a command line without a shell -------------------------------------------------------
class Word(NamedTuple):
    text: str
    dynamic: bool                    # contains a variable or command output
    inner: Tuple[str, ...]           # commands inside $(...), `...` or <(...)


class Segment(NamedTuple):
    words: List[Word]
    inputs: List[Word]               # files given with "<"
    piped: bool                      # reads the output of the segment before it


_PIECE = re.compile(
    r"(?P<space>(?:[ \t\r]|\\\n)+)|(?P<op>&&|\|\|?|;;?|&(?![>\d])|\n|[()])|(?P<sub><\(|>\(|\$\()|(?P<redir>(?:\d|&)?(?:>>?\|?|<{1,3})(?:&\d|&-)?)|"
    r"(?P<dq>\"(?:\\[\s\S]|[^\"\\])*\")|(?P<sq>'[^']*')|(?P<tick>`(?:\\[\s\S]|[^`\\])*`)|(?P<esc>\\[\s\S])|"
    r"(?P<var>\$\{[^}\n]{0,200}\}|\$[\w@*#?!$-]+)|(?P<plain>[^\s&|;()\"'`$<>\\]+)|(?P<bad>[\s\S])")
_INNER = re.compile(r"\$\(((?:[^()]|\([^()]{0,500}\)){0,2000})\)|`([^`]{0,2000})`")


def split_command(command: str) -> Tuple[List[Segment], bool]:
    """(segments, understood). Understands quoting, pipes, lists and command substitution."""
    segments: List[Segment] = []
    words: List[Word] = []
    inputs: List[Word] = []
    text, inner = [], []             # the word being built
    started = dynamic = piped = False
    target, understood = "", True
    at = 0

    def end_word() -> None:
        nonlocal started, dynamic, target, text, inner
        if started:
            word = Word("".join(text), dynamic, tuple(inner))
            if target == "<":
                inputs.append(word)
            elif not target:
                words.append(word)
            elif word.inner:
                words.append(Word("", True, word.inner))
            target = ""
        text, inner, started, dynamic = [], [], False, False

    def end_segment(pipe: bool) -> None:
        nonlocal words, inputs, piped, target
        end_word()
        if words or inputs:
            segments.append(Segment(words, inputs, piped))
        words, inputs, piped, target = [], [], pipe, ""

    while at < len(command):
        piece = _PIECE.match(command, at)
        kind, value = piece.lastgroup, piece.group(0)
        at = piece.end()
        if kind == "space":
            end_word()
        elif kind == "op":
            end_segment(value == "|")
        elif kind == "redir":
            end_word()
            target = "" if "&" in value[1:] else "<" if value.endswith("<") else ">"
        else:
            started = True
            if kind == "sub":
                closing = _closing(command, at)
                inner.append(command[at:closing])
                understood = understood and closing < len(command)
                at, dynamic = closing + 1, True
            elif kind == "dq":
                body = value[1:-1]
                if "$" in body or "`" in body:
                    dynamic = dynamic or bool(re.search(r"(?<!\\)[$`]", body))
                    inner += [a or b for a, b in _INNER.findall(body)]
                text.append(re.sub(r"\\([\"\\$`\n])", r"\1", body))
            elif kind == "sq":
                text.append(value[1:-1])
            elif kind == "tick":
                inner.append(value[1:-1])
                dynamic = True
            elif kind == "esc":
                text.append(value[1])
            elif kind == "bad":
                understood = understood and value not in "\"'`"
                text.append(value)
            else:
                dynamic = dynamic or kind == "var"
                text.append(value)
    end_segment(False)
    return segments, understood


def _closing(command: str, at: int) -> int:
    depth = 1
    for f in re.compile(r"[()]").finditer(command, at):
        depth += 1 if f.group(0) == "(" else -1
        if not depth:
            return f.start()
    return len(command)


class _Step:
    """One install step: where it is written, and what was learned while following it."""

    def __init__(self, label: str, path: str, line: int, command: str, folder: str, context: str = AUTO,
                 strict: bool = True, scripts: Optional[Dict[str, str]] = None):
        self.label, self.path, self.line, self.command = label, path, line, command[:400]
        self.folder, self.context, self.strict, self.scripts = folder, context, strict, scripts
        self.followed = self.unknown = self.fetches = self.severe = self.inline = self.lost = False
        self.seen: Set[Tuple[str, str]] = set()


def _finding(rule: str, title: str, severity: str, confidence: str, observed: str, why: str, action: str,
             uncertainty: str, path: str, line: int = 0, snippet: str = "", topic: str = "install-script") -> m.Finding:
    return m.Finding(rule, title, severity, confidence, "behavior", observed, why, action, uncertainty, topic,
                     path, line, snippet.strip()[:400])


_READ_SCRIPT = "Read what the script does before installing, or install with scripts turned off (npm install --ignore-scripts)."
_ITS_POWER = "It runs by itself, with your permissions, as soon as someone installs this."


class _Review:
    """One run. Remembers what was followed, so shared files are inspected once."""

    def __init__(self, ctx: Context, result: m.EngineResult):
        self.ctx, self.tree, self.result = ctx, ctx.tree, result
        self.seen: Set[Tuple[str, str]] = set()
        self.roots: Set[str] = set()
        self.done: Set[str] = set()
        self.cut = False
        # macOS and Windows treat Package.json and package.json as one file.
        self.lower = {e.rel.lower(): e for e in reversed(self.tree.files)}
        self.packages: Dict[str, dict] = {}
        self._bins: Optional[Dict[str, Entry]] = None
        self._made: Optional[Set[str]] = None

    def add(self, finding: m.Finding) -> None:
        finding.snippet = finding.snippet[:400]
        self.result.findings.append(finding)

    def limit(self, text: str) -> None:
        if text not in self.result.limitations:
            self.result.limitations.append(text)

    def note_file(self) -> None:
        self.result.files_applicable += 1
        self.result.files_examined += 1

    def get(self, rel: str) -> Optional[Entry]:
        return self.tree.get(rel) or self.lower.get(rel.lower())

    def lost(self, step: _Step, reason: str) -> None:
        """An install step GhostScan could not follow must never look like a clean one."""
        if step.lost or step.context != AUTO:
            return
        step.lost = True
        self.add(_finding(
            "GS-INSTALL-019", "An install step could not be followed", "medium", "medium",
            "%s %s." % (step.label, reason),
            _ITS_POWER + " GhostScan could not see what this one does.",
            "Have someone read this step before you install, or install with scripts turned off.",
            "What this step does is unknown.", step.path, step.line, step.command))

    # -- finding the file a name refers to ------------------------------------------------------------
    def locate(self, name: str, *folders: str, lang: str = "") -> Optional[Entry]:
        """The project file a name refers to. Never leaves the inspected folder."""
        for base in dict.fromkeys(folders + ("",)):
            target = posixpath.normpath(posixpath.join(base, name.replace("\\", "/")))
            if target.startswith(("..", "/")):
                continue
            entry = self.get(target)
            if entry is not None:
                return entry
            package = self.packages.get(target if target != "." else "")
            main = package.get("main") if package and lang in ("", CLIKE) else None
            names = [posixpath.join(target, main), posixpath.join(target, main) + ".js"] if isinstance(main, str) else []
            names += [target + ext for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".node", ".py", ".rb", ".sh")]
            names += [posixpath.join(target, index) for index in ("index.js", "index.cjs", "index.mjs", "index.ts", "__init__.py", "__main__.py")]
            for candidate in names:
                entry = self.get(posixpath.normpath(candidate))
                if entry is not None:
                    return entry
        return None

    def outside(self, name: str, *folders: str) -> bool:
        """True when a name points into a dependency folder GhostScan skipped, reported by how it got there."""
        if not self.tree.skipped_dirs or _DATA_FILE.search(name):
            return False
        for base in dict.fromkeys(folders + ("",)):
            target = posixpath.normpath(posixpath.join(base, name))
            parts = target.split("/")
            skipped = next(("/".join(parts[:i + 1]) for i, part in enumerate(parts) if part in SKIP_DIRS
                            and "/".join(parts[:i + 1]) in self.tree.skipped_dirs), None)
            # Existence is all that is checked here; the file itself is not opened.
            if skipped is None or not any(os.path.lexists(os.path.join(self.tree.base, target + ext))
                                          for ext in ("", ".js", ".cjs", ".mjs", ".py")):
                continue
            if (target, "") not in self.seen:
                self.seen.add((target, ""))
                self._report_skipped(target, skipped)
            return True
        return False

    def _report_skipped(self, target: str, skipped: str) -> None:
        # Folders that came with the project are listed in Git's index and get inspected. One that is
        # skipped although there is an index was made on this computer by an earlier install.
        local = os.path.isfile(os.path.join(self.tree.base, ".git", "index"))
        ordinary = bool(_ORDINARY_TOOL.match(target[len(skipped):]))
        if ordinary and local:
            return
        quiet = local or ordinary or posixpath.basename(skipped) in self.made_here()
        self.add(_finding(
            "GS-INSTALL-008", "Install runs a file that was not inspected", "low" if quiet else "medium", "high",
            "An install-time command uses a file inside a dependency folder that GhostScan skips.",
            "The folder looks like one your own computer created during an earlier install." if quiet
            else "Hiding a program there would keep it out of this review.",
            "Have someone look at that file before you install, or delete that folder and let the installer recreate it.",
            "What the file does is unknown.", target))

    def made_here(self) -> Set[str]:
        """Names of Python environments that a script in this project creates."""
        if self._made is None:
            self._made = set()
            for entry in self.tree.text_files():
                if entry.size > 200_000 or not (language(entry, self.tree.data(entry)[:100]) or entry.name in _HANDLERS
                                                or entry.name.lower() in _HANDLERS):
                    continue
                data = self.tree.data(entry)
                if b"venv" not in data and b"virtualenv" not in data and b"uv sync" not in data:
                    continue
                for f in islice(_MAKES_VENV.finditer(decode(data)), 200):
                    named = re.findall(r"[\w.-]{1,40}", f.group(1) or "")
                    self._made.update(n for n in named if n in SKIP_DIRS)
                    if not named or "uv" in f.group(0)[:3]:
                        self._made.add(".venv")
        return self._made

    def bins(self) -> Dict[str, Entry]:
        """Commands that packages inside this project provide. They shadow well-known tools."""
        if self._bins is None:
            self._bins = {}
            for folder, package in self.packages.items():
                declared = package.get("bin")
                if isinstance(declared, str):
                    declared = {str(package.get("name", "")).rsplit("/", 1)[-1]: declared}
                for name, path in declared.items() if isinstance(declared, dict) else ():
                    entry = self.locate(path, folder) if isinstance(path, str) else None
                    if entry is not None and "node_modules/" not in entry.rel:
                        self._bins.setdefault(name, entry)
        return self._bins

    # -- files that run ---------------------------------------------------------------------------------
    def file(self, entry: Entry, context: str, depth: int = 0, lang: str = "", folder: str = "") -> None:
        key = (entry.rel, context if context == SCRIPT else lang or AUTO)
        if key in self.seen:
            return
        if len(self.seen) >= _MAX_FOLLOWED or depth > _MAX_DEPTH or self.ctx.expired():
            if context == AUTO:
                self.cut = True
            return
        self.seen.add(key)
        self.note_file()
        data = self.tree.data(entry)
        own = language(entry, data[:100])
        if (entry.magic or (entry.binary and not own)) and (entry.rel, "compiled") not in self.seen:
            self.seen.add((entry.rel, "compiled"))
            self.add(_finding(
                "GS-INSTALL-007", "Install runs a compiled program", "medium", "medium",
                "An install-time command refers to a compiled or unreadable file.",
                "Compiled programs cannot be read like source code, so nobody can easily check them.",
                "Ask where this file comes from and whether you can build it yourself.",
                "What the program does is unknown.", entry.rel))
        if entry.magic:
            return
        if context == AUTO and entry.size and not data:
            self.limit("A file that runs during install could not be read.")
            return
        if context == AUTO and entry.truncated:
            self.limit("A file that runs during install is too large to inspect completely.")
        lang = lang or own or SHELL
        found = inspect(data, entry.rel, lang, context)
        for finding in found:
            self.add(finding)
        text = decode(data)
        if context == AUTO:
            self._install_activity(entry, text, lang, found)
        here = posixpath.dirname(entry.rel)
        self._references(text, lang, entry, context, depth, here, folder or here)
        if lang == PYTHON and entry.ext not in (".rb", ".pl", ".pm", ".gemspec") and entry.name != "Gemfile":
            _python_effects(self, entry, text, context, depth)

    def _install_activity(self, entry: Entry, text: str, lang: str, found: List[m.Finding]) -> None:
        """Network and process use is normal in an app, but worth a look in an install script."""
        net = _FETCHES.search(text) if lang in _SHELLS else _NET_CODE.search(text)
        if not net or any(f.severity in ("critical", "high") for f in found) or entry.name == "setup.py":
            return
        if lang in _SHELLS and Source(text, lang).role(net.start()) != "run":
            return
        line = text.count("\n", 0, net.start()) + 1
        if _COMPUTER.search(text) and lang not in _SHELLS:
            self.add(_finding(
                "GS-INSTALL-004", "May report details about your computer during install", "medium", "medium",
                "A script that runs during install reads your computer or user name and contacts the internet.",
                "Fake packages do this to find out who installed them. Some honest packages do it for statistics.",
                _READ_SCRIPT, "GhostScan did not confirm that the two are connected.", entry.rel, line,
                topic="exfiltration"))
        elif lang in _SHELLS or _RUN_CODE.search(text):
            self.add(_finding(
                "GS-INSTALL-003", "Downloads and starts something during install", "medium", "medium",
                "A script that runs during install contacts the internet and can start other programs.",
                "Some honest packages fetch a ready-made program this way. What they fetch is not part of this review.",
                _READ_SCRIPT, "The downloaded files were not inspected.", entry.rel, line))
        else:
            self.add(_finding(
                "GS-INSTALL-005", "Contacts the internet during install", "low", "medium",
                "A script that runs during install makes a web request.",
                "It may download data or report the install.", _READ_SCRIPT,
                "The request was not made, so the reply is unknown.", entry.rel, line))

    def _references(self, text: str, lang: str, entry: Entry, context: str, depth: int, here: str, folder: str) -> None:
        """Follow what a running file imports, loads or starts."""
        step = _Step("A script that runs during install", entry.rel, 0, "", here, context, strict=False)
        if lang in _SHELLS:
            self._shell_lines(text, step, folder, depth)
            return
        text = _join_paths(text)
        names: Dict[Tuple[str, str], None] = {}             # each once, in the order they appear
        for f in _REQUIRES.finditer(text):
            name = f.group(1) or f.group(2)
            if not name.endswith(".json"):
                names[name, "" if lang == PYTHON else CLIKE] = None
        for f in _RELATIVE.finditer(text):
            name = f.group(1) or f.group(2)
            if not _DATA_FILE.search(name) and not _SETTINGS_FILE.search(name):
                names[name, ""] = None
        if lang == PYTHON:
            for f in _PY_IMPORT.finditer(text):
                for name in _python_modules(f.group(1) or "", f.group(2) or "", f.group(3) or ""):
                    names[name, PYTHON] = None
        elif re.search(r"\beval\s{0,3}\(|runIn\w{0,10}Context|\bFunction\s{0,3}\(|_compile\s{0,3}\(", text):
            for f in _READS_FILE.finditer(text):            # eval(fs.readFileSync("./notes.txt"))
                names[f.group(1), CLIKE] = None
        commands = list(islice(_started_commands(text), _MAX_NAMES + 1))
        if len(names) > _MAX_NAMES or len(commands) > _MAX_NAMES:
            self.cut = self.cut or context == AUTO
        for name, language_of in islice(names, _MAX_NAMES):
            self._follow_name(name, here, folder, context, depth, language_of)
        for command, pos in dict(reversed(commands)).items():
            step.line, step.command, step.lost = text.count("\n", 0, pos) + 1, command[:400], False
            self.run(command, step, folder, depth + 1)

    def _follow_name(self, name: str, here: str, folder: str, context: str, depth: int, lang: str) -> None:
        entry = self.locate(name, here, folder, lang=lang)
        if entry is not None:
            self.file(entry, context, depth + 1, "" if language(entry) else lang, folder)
        elif context == AUTO:
            self.outside(name, here, folder)

    def _shell_lines(self, text: str, step: _Step, folder: str, depth: int) -> None:
        source, cwd = Source(text, SHELL), folder
        text, done, seen = source.text, 0, set()
        for f in _WORTH_PARSING.finditer(text):
            if f.end() <= done:
                continue
            start = text.rfind("\n", 0, f.end() - 1) + 1
            end = text.find("\n", f.end())
            end = len(text) if end < 0 else end
            line = text[start:min(end, start + _MAX_COMMAND + 1)]
            if (cwd, line) in seen:
                done = end
                continue
            if source.role(f.end() - 1) != "run":            # inside a message; look further along the line
                done = f.end() + (end - start) // 50
                continue
            done = end
            seen.add((cwd, line))
            if len(seen) > _MAX_NAMES:
                self.cut = self.cut or step.context == AUTO
                break
            step.line, step.command, step.lost = source.line(f.start()), line[:400], False
            # "[ -f x ] && . x" says itself that the file may be missing.
            step.strict = not re.search(r"\[|\btest\s|\|\||\bif\b", line)
            cwd = self.run(line, step, cwd, depth + 1)
        step.strict = False

    # -- commands --------------------------------------------------------------------------------------
    def step(self, command: str, label: str, path: str, line: int, folder: str, scripts: Optional[Dict[str, str]] = None,
             quiet: bool = False) -> None:
        """A whole install step: inspect the text, follow it, then say what kind of step it is."""
        step = _Step(label, path, line, command, folder, scripts=scripts)
        self._text(command, step)
        self.run(command, step, folder, 0)
        if step.severe:
            return
        if step.fetches:
            self.add(_finding(
                "GS-INSTALL-002", "Downloads a file from the internet during install", "high", "medium",
                "%s contains a download command." % label,
                "The file is fetched without asking, can change at any time, and is not part of this review.",
                _READ_SCRIPT, "The downloaded file was not inspected.", path, line, command))
        elif step.inline:
            self.add(_finding(
                "GS-INSTALL-006", "A program is packed into the install command", "high", "medium",
                "%s carries code in the command itself, and that code uses the network, other programs or hidden text." % label,
                "Honest projects keep install code in a normal file where people can read it.",
                _READ_SCRIPT, "", path, line, command))
        elif quiet or step.lost:
            return
        elif step.followed:
            self.add(_finding(
                "GS-INSTALL-001", "Runs its own script during install", "low", "high",
                "%s starts a script or program from this project." % label, _ITS_POWER, _READ_SCRIPT,
                "GhostScan inspected the script too, and lists anything it found separately.", path, line, command))
        elif step.unknown:
            self.add(_finding(
                "GS-INSTALL-017", "Runs a command GhostScan does not recognize during install", "low", "medium",
                "%s starts a tool that is not a well-known build tool." % label, _ITS_POWER, _READ_SCRIPT,
                "What the tool does was not checked.", path, line, command))
        else:
            self.add(_finding(
                "GS-INSTALL-010", "Runs a routine build step during install", "info", "high",
                "%s calls common developer tools." % label,
                "This is normal for packages that prepare themselves for use.", "No action needed.", "",
                path, line, command))

    def _text(self, text: str, step: _Step, lang: str = SHELL) -> None:
        for finding in inspect(text.encode("utf-8", "replace"), step.path, lang, step.context):
            finding.line = step.line
            step.severe = step.severe or finding.severity in ("critical", "high")
            self.add(finding)

    def run(self, command: str, step: _Step, cwd: str, depth: int) -> str:
        """Follow every program a command line starts. Returns the folder it ends in."""
        if not command.strip():
            return cwd
        if len(command) > _MAX_COMMAND or depth > 2 * _MAX_DEPTH:
            self.lost(step, "is too long or too deeply nested to follow")
            return cwd
        segments, understood = split_command(command)
        if not understood and step.strict:
            self.lost(step, "has quotes or brackets that do not match")
        before: Optional[Segment] = None
        for segment in segments:
            cwd = self._segment(segment, before if segment.piped else None, step, cwd, depth)
            before = segment
        return cwd

    def _segment(self, segment: Segment, before: Optional[Segment], step: _Step, cwd: str, depth: int) -> str:
        for word in segment.words:
            for inner in word.inner:
                self.run(inner, step, cwd, depth + 1)
        words = self._unwrap(segment.words, step, cwd, depth)
        if not words:
            return cwd
        first, args = words[0], words[1:]
        name = first.text.replace("\\", "/")
        if first.dynamic:
            known = re.match(r"^\$\{?(npm_execpath|npm_node_execpath|NODE|NODE_BIN|PYTHON\d?|SHELL|BASH|PY|MAKE)\}?$", name)
            if known:
                name = {"npm_execpath": "npm", "PY": "python", "SHELL": "sh", "BASH": "bash", "MAKE": "make"}.get(
                    known.group(1), "python" if known.group(1).startswith("PYTHON") else "node")
            else:
                self._target(first, "", step, cwd, depth)
                return cwd
        program = re.sub(r"\.(?:exe|cmd)$", "", posixpath.basename(name))
        system = name.startswith(("/bin/", "/usr/", "/opt/homebrew/bin/")) and (program in _INTERPRETERS or program in _ROUTINE)
        if "/" in name and not system:
            tool = re.match(r"^(?:\./|\.\./)*node_modules/\.bin/([\w.-]+)$", name)
            if not tool or self.locate(name, cwd):
                self._target(first, "", step, cwd, depth)
                return cwd
        local = self.bins().get(program)
        if local is not None:
            step.followed = True
            self.file(local, step.context, depth, "", cwd)
            return cwd
        if program in _FETCHERS:
            step.fetches = step.fetches or step.path != "" and step.strict
        elif program in ("cd", "pushd"):
            return self._enter(args, step, cwd)
        elif program in (".", "source"):
            if args:
                self._target(args[0], SHELL, step, cwd, depth)
        elif program == "eval":
            self._feed(args, step, cwd, depth)
        elif program == "bun" and args and (args[0].text == "run" and len(args) > 1 and "." in args[1].text or "." in args[0].text):
            self._target(args[1] if args[0].text == "run" else args[0], CLIKE, step, cwd, depth)
        elif program in _MANAGERS:
            self._manager(program, args, step, cwd, depth)
        elif program in _LAUNCHERS:
            self._launch(args, step, cwd, depth)
        elif re.sub(r"[\d.]+$", "", program) == "python" or program in _INTERPRETERS:
            self._interpreter(program, args, segment, before, step, cwd, depth)
        elif program in _RUN_MANY:
            for word in args:
                if not word.text.startswith("-"):
                    self._script(word, step, cwd, depth, globs=True)
        elif program == "concurrently":
            for word in args:
                if not word.text.startswith("-"):
                    self.run(re.sub(r"^(?:npm|yarn|pnpm|bun):(\S+)$", r"npm run \1", word.text), step, cwd, depth + 1)
        elif program in _RUN_EVERYWHERE:
            names = [w for w in args if not w.text.startswith("-") and w.text not in ("run", "run-many", "exec", "bootstrap")]
            for word in names[:5]:
                self._everywhere(word, step, depth)
        elif program in ("make", "gmake"):
            self._make(args, step, cwd, depth)
        elif program in ("xargs", "find", "parallel", "watch", "timeout", "retry"):
            starts = next((i for i, w in enumerate(args) if w.text in _INTERPRETERS or w.text.startswith("./") and program != "find"), None)
            if starts is not None:
                rest = args[starts:]
                self._segment(Segment(rest, [], bool(before)), before, step, cwd, depth + 1)
                if len(rest) < 2 or rest[1].text in ("{}", "-c") or rest[1].text.startswith("-"):
                    self.lost(step, "picks the files it runs while it is running")
        elif program == "php" or program == "artisan":
            step.unknown = True
        elif program in _ROUTINE:
            self._tool_config(program, args, step, cwd, depth)
        elif step.strict or step.context == AUTO:
            committed = self.locate("node_modules/.bin/" + program, cwd) if program else None
            if committed is not None:
                step.followed = True
                self.file(committed, step.context, depth, "", cwd)
            else:
                step.unknown = True
        return cwd

    def _unwrap(self, words: List[Word], step: _Step, cwd: str, depth: int) -> List[Word]:
        """Drop variables and wrappers such as sudo or cross-env in front of the program."""
        words = list(words)
        wrapped = False
        while words:
            text = words[0].text
            assigned = re.match(r"^([A-Za-z_]\w{0,60})=", text)
            if assigned:
                name, value = assigned.group(1), text[assigned.end():]
                if name == "NODE_OPTIONS":
                    self.run("node " + value, step, cwd, depth + 1)
                elif name in ("BASH_ENV", "ENV", "PYTHONSTARTUP", "ZDOTDIR") and value:
                    self._target(Word(value, words[0].dynamic, ()), PYTHON if name.startswith("PY") else SHELL, step, cwd, depth)
                elif name in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_PATH", "PYTHONPATH") and value and name[0] in "LD":
                    self.lost(step, "loads an extra library into the programs it starts")
            elif text in _WRAPPERS and (len(words) > 1 or text != "command"):
                wrapped = True
            elif not (wrapped and text.startswith("-") and len(text) > 1):
                break
            words.pop(0)
        return words

    def _enter(self, args: List[Word], step: _Step, cwd: str) -> str:
        where = next((w for w in args if not w.text.startswith("-")), None)
        if where is None:
            return cwd
        name = where.text
        if where.dynamic:
            name = _strip_variable(name)
            if name is None or "$" in name:
                return step.folder
        target = posixpath.normpath(posixpath.join(cwd, name))
        self.outside(name, cwd)
        if target.startswith(("..", "/")):
            if step.strict:
                self.lost(step, "continues in a folder outside this project")
            return cwd
        return "" if target == "." else target

    def _target(self, word: Word, lang: str, step: _Step, cwd: str, depth: int, optional: bool = False) -> bool:
        """The file a command starts."""
        name = word.text
        if word.dynamic:
            name = _strip_variable(name)
            if not name or "$" in name:
                if step.strict and not optional:
                    self.lost(step, "chooses the program it runs while it is running")
                return False
        if re.search(r"[*?\[]", name):
            pattern = posixpath.normpath(posixpath.join(cwd, name))[:200]
            matches = [e for e in self.tree.files if fnmatch.fnmatchcase(e.rel, pattern)][:20]
            for entry in matches:
                self.file(entry, step.context, depth, lang, cwd)
            step.followed = step.followed or bool(matches)
            if not matches and step.strict:
                self.lost(step, "runs files that GhostScan could not find")
            return bool(matches)
        entry = None if name.startswith("/") and not word.dynamic else self.locate(name, cwd, step.folder, lang=lang)
        if entry is not None:
            step.followed = True
            self.file(entry, step.context, depth, lang, cwd)
            return True
        if self.outside(name, cwd, step.folder):
            return True
        if step.strict and not optional and step.context == AUTO and not step.lost:
            step.lost = True
            self.add(_finding(
                "GS-INSTALL-018", "Runs an install script that is not in this project", "medium", "high",
                "%s starts a script file that GhostScan could not find here." % step.label,
                "The script may be created by a build step, be downloaded, or sit somewhere else on your computer.",
                _READ_SCRIPT, "The script was not inspected.", step.path, step.line, step.command))
        return False

    def _interpreter(self, program: str, args: List[Word], segment: Segment, before: Optional[Segment], step: _Step,
                     cwd: str, depth: int) -> None:
        lang = _INTERPRETERS.get(program, PYTHON)
        if program == "deno" and args and args[0].text in ("run", "eval", "task"):
            args = args[1:]
        at = 0
        while at < len(args):
            word = args[at]
            text = word.text
            at += 1
            if text == "--":
                continue
            if not (text.startswith("-") and len(text) > 1):
                self._target(word, lang, step, cwd, depth)
                return
            flag, joined, value = text.partition("=")
            kind = _flag_kind(program, lang, flag)
            if not kind:
                continue
            if not joined:
                if at >= len(args):
                    break
                value_word = args[at]
                at += 1
            else:
                value_word = Word(value, word.dynamic, word.inner)
            if kind == "code":
                self._inline(value_word, lang, step, cwd, depth)
                return
            if kind == "file":
                self._target(value_word, lang, step, cwd, depth)
                return
            if kind == "module":
                name = value_word.text.replace(".", "/")
                entry = self.locate(name + "/__main__", cwd, lang=PYTHON) or self.locate(name, cwd, lang=PYTHON)
                if entry is not None:
                    step.followed = True
                    self.file(entry, step.context, depth, PYTHON, cwd)
                elif value_word.dynamic and step.strict:
                    self.lost(step, "chooses the program it runs while it is running")
                return
            if kind == "load":
                local = value_word.text.startswith((".", "/")) or value_word.dynamic
                self._target(value_word, lang, step, cwd, depth, optional=not local)
        for word in segment.inputs:
            self._target(word, lang, step, cwd, depth)
        if not segment.inputs and before is not None:
            self._piped(before, lang, step, cwd, depth)

    def _piped(self, before: Segment, lang: str, step: _Step, cwd: str, depth: int) -> None:
        """`cat notes.txt | sh`: the files named on the left are what runs."""
        program = before.words[0].text if before.words else ""
        if program in ("echo", "printf"):
            for word in before.words[1:]:
                self._inline(word, lang, step, cwd, depth)
            return
        found = False
        for word in before.words[1:] + before.inputs:
            entry = None if word.dynamic or word.text.startswith("-") else self.locate(word.text, cwd, step.folder)
            if entry is not None:
                found = step.followed = True
                self.file(entry, step.context, depth, lang, cwd)
        if not found and step.strict and program not in _FETCHERS:
            self.lost(step, "runs the output of another command")

    def _inline(self, word: Word, lang: str, step: _Step, cwd: str, depth: int) -> None:
        """Code given on the command line."""
        code = word.text
        if lang in _SHELLS:
            self._text(code, step, lang)
            self.run(code, step, cwd, depth + 1)
            if word.dynamic and re.match(r"^\s{0,3}\$[\w{]", code) and step.strict:
                self.lost(step, "chooses the program it runs while it is running")
            return
        self._text(code, step, lang)
        step.inline = step.inline or bool(_INLINE_RISK.search(code))
        step.unknown = True
        where = Entry(step.path, "", 0, False)
        self._references(code, lang, where, step.context, depth, cwd, cwd)
        for f in _RELATIVE.finditer(code):
            if self.locate(f.group(1) or f.group(2), cwd) is not None:
                step.followed = True

    def _feed(self, args: List[Word], step: _Step, cwd: str, depth: int) -> None:
        """eval: runs its arguments, which may be the contents of a file."""
        text = " ".join(w.text for w in args)
        if text.strip() and not text.lstrip().startswith("$"):
            self.run(text, step, cwd, depth + 1)
        found = False
        for word in args:
            for inner in word.inner:
                for segment in split_command(inner[:_MAX_COMMAND])[0]:
                    for part in segment.words[1:] + segment.inputs:
                        entry = None if part.dynamic else self.locate(part.text, cwd)
                        if entry is not None:
                            found = step.followed = True
                            self.file(entry, step.context, depth, SHELL, cwd)
        if any(w.dynamic for w in args) and not found and step.strict and not any(w.inner for w in args):
            self.lost(step, "chooses the program it runs while it is running")

    # -- package managers and task runners ---------------------------------------------------------------
    def _scripts(self, folder: str, step: _Step) -> Tuple[str, Dict[str, str]]:
        """Scripts of the nearest package.json at or above the folder, and that folder."""
        if step.scripts is not None:
            return folder, step.scripts
        while True:
            package = self.packages.get(folder)
            if package is not None:
                scripts = package.get("scripts")
                return folder, {k: v for k, v in scripts.items() if isinstance(v, str)} if isinstance(scripts, dict) else {}
            if not folder:
                return "", {}
            folder = posixpath.dirname(folder)

    def _script(self, word: Word, step: _Step, cwd: str, depth: int, globs: bool = False) -> bool:
        """`npm run name`, with the pre and post scripts npm adds."""
        folder, scripts = self._scripts(cwd, step)
        name = re.sub(r"^npm:", "", word.text).split(" ")[0]
        if word.dynamic:
            self.lost(step, "chooses the script it runs while it is running")
            return True
        names = [name]
        if globs and "*" in name:
            pattern = re.compile("".join(".*" if part == "**" else "[^:]*" if part == "*" else re.escape(part)
                                         for part in re.split(r"(\*\*|\*)", name[:100])) + r"\Z")
            names = [n for n in scripts if pattern.match(n)][:50]
        found = False
        for name in names:
            for each in ("pre" + name, name, "post" + name):
                if each not in scripts or (folder, each) in step.seen:
                    continue
                found = True
                step.seen.add((folder, each))
                self._text(scripts[each], step)
                self.run(scripts[each], step, folder, depth + 1)
        return found or any((folder, n) in step.seen for n in names)

    def _everywhere(self, word: Word, step: _Step, depth: int) -> None:
        for folder in list(self.packages)[:300]:
            if "node_modules" not in folder:
                self._script(word, step, folder, depth)

    def _manager(self, program: str, args: List[Word], step: _Step, cwd: str, depth: int) -> None:
        everywhere, plain = False, []
        at = 0
        while at < len(args):
            text = args[at].text
            flag, joined, value = text.partition("=")
            at += 1
            if flag in ("--prefix", "-C", "--cwd", "--dir") and (joined or at < len(args)):
                value = value if joined else args[at].text
                at += 0 if joined else 1
                cwd = self._enter([Word(value, "$" in value, ())], step, cwd)
            elif flag in ("-r", "--recursive", "-ws", "--workspaces"):
                everywhere = True
            elif flag in ("-w", "--workspace", "--filter", "-F"):
                everywhere = True
                at += 0 if joined else 1
            elif text == "--":
                break
            elif not text.startswith("-") or args[at - 1].dynamic:
                plain.append(args[at - 1])
        action = plain[0].text if plain else "install"
        if action in ("workspaces", "workspace", "foreach") or everywhere and action in ("run", "run-script"):
            for word in plain[1:]:
                if word.text not in ("run", "foreach", "run-script"):
                    self._everywhere(word, step, depth)
            return
        if action in ("run", "run-script", "rum", "urn"):
            if len(plain) > 1:
                self._everywhere(plain[1], step, depth) if everywhere else self._script(plain[1], step, cwd, depth)
        elif action in ("exec", "x", "dlx"):
            start = next(i for i, w in enumerate(args) if w is plain[0]) + 1
            self._launch(args[start:], step, cwd, depth)
        elif action in ("install", "i", "ci", "add", "link", "rebuild", "clean-install", "isntall"):
            self.root(cwd)
            for word in plain[1:]:
                path = re.sub(r"^(?:file|link|portal):", "", word.text)
                if path.startswith("."):
                    self.root(posixpath.normpath(posixpath.join(cwd, path)))
                elif step.strict and not word.dynamic:
                    self.add(_finding(
                        "GS-INSTALL-020", "Installs another package during install", "medium", "medium",
                        "%s installs a package that is not in the project's own list of dependencies." % step.label,
                        "That package can run its own install steps, and dependency lists do not show it.",
                        _READ_SCRIPT, "The extra package was not inspected.", step.path, step.line, step.command))
        elif action in ("test", "t", "tst", "start", "stop", "restart"):
            self._script(Word("test" if action in ("t", "tst") else action, False, ()), step, cwd, depth)
        elif everywhere:
            self._everywhere(plain[0], step, depth)
        elif program != "npm" and not self._script(plain[0], step, cwd, depth):
            start = next(i for i, w in enumerate(args) if w is plain[0])
            self._segment(Segment(args[start:], [], False), None, step, cwd, depth + 1)

    def _launch(self, args: List[Word], step: _Step, cwd: str, depth: int) -> None:
        """npx and friends: the first word that is not an option is the program."""
        at = 0
        while at < len(args) and args[at].text.startswith("-"):
            flag, joined, value = args[at].text.partition("=")
            if flag in ("-c", "--call"):
                self.run(value if joined else args[at + 1].text if at + 1 < len(args) else "", step, cwd, depth + 1)
                return
            at += 2 if flag in ("-p", "--package") and not joined else 1
        if at < len(args) and depth < 2 * _MAX_DEPTH:
            self._segment(Segment(args[at:], [], False), None, step, cwd, depth + 1)

    def _tool_config(self, program: str, args: List[Word], step: _Step, cwd: str, depth: int) -> None:
        """Build tools run their JavaScript settings files."""
        for i, word in enumerate(args[:-1]):
            if word.text in ("-c", "--config") and re.search(r"\.[cm]?[jt]s$", args[i + 1].text):
                self._target(args[i + 1], CLIKE, step, cwd, depth, optional=True)
        if program not in ("gulp", "grunt", "rollup", "webpack", "vite", "tsup", "tsdown", "unbuild", "babel", "next", "nuxt", "astro",
                           "svelte-kit", "nuxi", "eslint", "jest", "vitest", "postcss", "tailwindcss"):
            return
        prefix = cwd + "/" if cwd else ""
        for name in ("gulpfile", "Gruntfile", "rollup.config", "webpack.config", "vite.config", "vitest.config", "babel.config", "eslint.config",
                     "jest.config", "tsup.config", "tsdown.config", "build.config", "postcss.config", "tailwind.config", "next.config",
                     "nuxt.config", "svelte.config", "astro.config"):
            if not name.lower().startswith(program[:4].lower()) and not (program == "unbuild" and name == "build.config"):
                continue
            for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".babel.js"):
                entry = self.get(prefix + name + ext)
                if entry is not None:
                    self.file(entry, step.context, depth, "", cwd)

    def _make(self, args: List[Word], step: _Step, cwd: str, depth: int) -> None:
        targets, name, at = [], "", 0
        while at < len(args):
            text = args[at].text
            at += 1
            if text in ("-C", "--directory", "-f", "--file", "--makefile") and at < len(args):
                if text in ("-C", "--directory"):
                    cwd = self._enter([args[at]], step, cwd)
                else:
                    name = args[at].text
                at += 1
            elif text.startswith("-C") and len(text) > 2:
                cwd = self._enter([Word(text[2:], args[at - 1].dynamic, ())], step, cwd)
            elif not text.startswith("-") and "=" not in text and not (text.isdigit() and args[at - 2].text in ("-j", "-l")):
                targets.append(args[at - 1])
        entry = self.locate(name, cwd) if name else next(
            (e for e in (self.get(posixpath.join(cwd, n)) for n in ("GNUmakefile", "makefile")) if e), None)
        if entry is None or any(t.dynamic for t in targets):
            self.lost(step, "runs a Makefile step that GhostScan could not find")
            return
        step.followed = True
        makefile = _Makefile(decode(self.tree.data(entry)))
        for target in [t.text for t in targets] or [makefile.default]:
            if not self.make_target(makefile, entry, target, step.context, cwd, depth):
                self.lost(step, "runs a Makefile step that GhostScan could not find")

    def make_target(self, makefile: "_Makefile", entry: Entry, target: str, context: str, cwd: str, depth: int) -> bool:
        """Inspect a target and everything it depends on."""
        queue, reached, known = [target], set(), False
        self.cut = self.cut or makefile.cut and context == AUTO
        while queue and len(reached) < 300:
            name = queue.pop(0)
            if name in reached:
                continue
            reached.add(name)
            for needs, line, recipe in makefile.rules_for(name):
                known = True
                queue += needs
                for number, command in recipe:
                    step = _Step("A Makefile step", entry.rel, number, command, cwd, context, strict=context == AUTO)
                    key = ("%s:%d" % (entry.rel, number), context)
                    if key in self.seen:
                        continue
                    self.seen.add(key)
                    for finding in inspect(command.encode("utf-8", "replace"), entry.rel, SHELL, context):
                        if context == AUTO or finding.severity in ("critical", "high", "medium"):
                            finding.line = number
                            self.add(finding)
                            step.severe = step.severe or finding.severity in ("critical", "high")
                    if depth < 2 * _MAX_DEPTH:
                        self.run(command, step, cwd, depth + 1)
                    if step.fetches and not step.severe and context == AUTO:
                        self.add(_finding(
                            "GS-INSTALL-003", "Downloads and starts something during install", "medium", "medium",
                            "A Makefile step that runs during install downloads a file.",
                            "What it fetches is not part of this review.", _READ_SCRIPT,
                            "The downloaded files were not inspected.", entry.rel, number, command))
        for line, command in makefile.immediate:
            for finding in inspect(command.encode("utf-8", "replace"), entry.rel, SHELL, context):
                finding.line = line
                self.add(finding)
        return known or target in makefile.files

    # -- folders that get installed ---------------------------------------------------------------------
    def root(self, folder: str) -> None:
        """Another folder whose own install steps run too: a workspace or a file: dependency."""
        folder = "" if folder in (".", "") else posixpath.normpath(folder)
        if folder.startswith(("..", "/")) or folder in self.roots or len(self.roots) > 2000:
            return
        self.roots.add(folder)
        prefix = folder + "/" if folder else ""
        for name, handler in _HANDLERS.items():
            entry = self.get(prefix + name)
            if entry is not None:
                self.handle(entry, handler)

    def handle(self, entry: Entry, handler) -> None:
        if entry.rel in self.done:
            return
        self.done.add(entry.rel)
        self.note_file()
        if entry.size and not self.tree.data(entry):
            self.limit("An install file could not be read.")
            return
        if entry.truncated:
            self.limit("An install file is too large to inspect completely.")
        handler(self, entry)


def _strip_variable(name: str) -> Optional[str]:
    """"$DIR/x.sh" and "$(dirname "$0")/x.sh" point next to the script far more often than not."""
    stripped = re.sub(r"^(?:\$\{?\w{1,60}(?:[^}/]{0,60}\})?|\$\([^)]{0,200}\)|)/", "", name)
    return stripped if stripped != name else None


def _flag_kind(program: str, lang: str, flag: str) -> str:
    """What the word after an interpreter option means: code, file, module, load, skip or nothing."""
    if lang == POWERSHELL:
        flag = flag.lower()
        if flag in ("-file", "-f"):
            return "file"
        if flag in ("-command", "-c", "-encodedcommand", "-enc", "-e", "-ec"):
            return "code"
        return "skip" if flag in ("-executionpolicy", "-ep", "-ex", "-version", "-windowstyle", "-w") else ""
    if lang == SHELL:
        if flag in ("--rcfile", "--init-file"):
            return "load"
        if flag in ("-o", "-O", "+o"):
            return "skip"
        return "code" if program == "osascript" and flag == "-e" or re.match(r"^-[a-zA-Z]{0,6}c$", flag) else ""
    if program == "php":
        return {"-r": "code", "-f": "file", "-d": "skip", "-c": "skip"}.get(flag, "")
    if program in ("ruby", "perl"):
        if flag in ("-r", "-I", "-C"):
            return "load" if flag == "-r" else "skip"
        return "code" if re.match(r"^-[a-zA-Z]{0,5}[eE]$", flag) else ""
    if lang == PYTHON:
        return {"-c": "code", "-m": "module", "-W": "skip", "-X": "skip"}.get(flag, "")
    if flag in ("-e", "-p", "-pe", "-ep", "--eval", "--print", "eval"):
        return "code"
    if flag in ("-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file"):
        return "load"
    return "skip" if flag in ("-C", "--conditions", "-P", "--project", "--tsconfig", "-O", "--compiler-options") else ""


# -- references inside files ------------------------------------------------------------------------------
_WORTH_PARSING = re.compile(
    r"(?:^|[;&|({!]|\b(?:then|do|else|sudo|exec|env|time)\b)[ \t]{0,40}(?:(?:sudo|exec|env|then|do)[ \t]{1,4})?(?:[A-Za-z_]\w{0,40}=[^\s;|&]{0,80}[ \t]{1,4}){0,3}"
    r"[\"']?(?:(?:/usr)?(?:/local)?/bin/)?(?:node|nodejs|tsx|ts-node|python[\d.]{0,4}|ruby|perl|php|deno|bash|sh|zsh|dash|pwsh|source|\.(?=[ \t])|"
    r"eval|make|npm|npx|yarn|pnpm|bun|cd|pushd|xargs|cat|\./|\$)", re.M)
_REQUIRES = re.compile(r"(?:\brequire|\bimport|\brequire_relative|\bload|\beval_gemfile|\bimportScripts|\bfork)\s{0,3}\(?\s{0,3}[\"'`](\.{0,2}/?[\w@./ -]{1,200})[\"'`]|"
                       r"\bfrom\s{0,3}[\"'](\.{1,2}/[\w@./ -]{1,200})[\"']")
_RELATIVE = re.compile(r"[\"'`](\.{1,2}/[\w@./-]{1,200})[\"'`]|__dirname\s{0,3},\s{0,3}[\"']([\w@./-]{1,200})[\"']")
_READS_FILE = re.compile(r"\breadFile(?:Sync)?\s{0,3}\([^\"'`\n]{0,60}[\"'`]([\w@./ -]{1,200})[\"'`]")
_PY_IMPORT = re.compile(r"(?m)^[ \t]{0,40}(?:from[ \t]{1,3}(\.{0,2}[\w.]{0,100})[ \t]{1,3}import[ \t]{1,3}\(?([\w, ]{1,200})|"
                        r"import[ \t]{1,3}([\w., ]{1,200}))")
_JOINS = re.compile(
    r"(?:(?:path\.|os\.path\.)?(?:join|resolve)\s{0,3}\(\s{0,3})(?:__dirname|process\.cwd\(\)|import\.meta\.dirname|[A-Za-z_][\w.]{0,40})"
    r"((?:\s{0,3},\s{0,3}[\"'][^\"'\n]{1,100}[\"']){1,6})\s{0,3}\)")
_STARTS = re.compile(
    r"(?<![A-Za-z0-9_])(?:os\.system|os\.popen|system|exec|execSync|execFile|execFileSync|spawn|spawnSync|fork|execa|execaCommand|execaSync|shell_exec|passthru|"
    r"subprocess\.\w{2,14}|Popen|check_call|check_output|Command::new|exec\.Command|run|call)\s{0,3}[( ]\s{0,3}(?=[\"'`\[])")
_LITERAL = re.compile(r"\"((?:\\.|[^\"\\\n]){0,2000})\"|'((?:\\.|[^'\\\n]){0,2000})'|`([^`$]{0,2000})`")


def _join_paths(text: str) -> str:
    """path.join(__dirname, "a", "b.sh") and __dirname + "/a" become './a/b.sh', on one line as before."""
    def joined(f: "re.Match[str]") -> str:
        return "'./%s'" % "/".join(re.findall(r"[\"']([^\"'\n]{1,100})[\"']", f.group(1)))
    text = re.sub(r"\bprocess\.execPath\b", "'node'", re.sub(r"\bsys\.executable\b", "'python'", text))
    text = re.sub(r"__dirname\s{0,3}\+\s{0,3}([\"'`])/", r"\1./", text)
    return _JOINS.sub(joined, re.sub(r"\$\{(?:__dirname|import\.meta\.dirname)\}/", "./", text))


def _started_commands(text: str) -> Iterator[Tuple[str, int]]:
    """Commands written out inside calls such as execSync("sh notes.md") or spawn("sh", ["notes.md"])."""
    for f in _STARTS.finditer(text):
        words = [a or b or c for a, b, c in _LITERAL.findall(text[f.end():f.end() + 400].split("\n\n")[0].split(";")[0])]
        if not words:
            continue
        yield words[0] if " " in words[0].strip() else " ".join("'%s'" % w.replace("'", "") for w in words[:12] if w), f.start()


def _python_modules(module: str, imported: str, plain: str) -> Iterator[str]:
    """Paths that `from module import imported` or `import plain` could refer to."""
    for part in plain.split(",") if plain else ():
        yield part.split(" as ")[0].strip().replace(".", "/") or "."
    if plain:
        return
    dots = len(module) - len(module.lstrip("."))
    base = "../" * (dots - 1) + module.lstrip(".").replace(".", "/")
    if base:
        yield base
    for name in imported.split(","):
        if name.strip():
            yield posixpath.join(base, name.split(" as ")[0].strip())


# -- Makefiles -------------------------------------------------------------------------------------------------
class _Makefile:
    """Targets, what they need, and their commands. Read line by line; nothing is expanded by running it."""

    def __init__(self, text: str):
        self.rules: Dict[str, List[Tuple[List[str], int, List[Tuple[int, str]]]]] = {}
        self.patterns: List[str] = []
        self.variables: Dict[str, str] = {}
        self.immediate: List[Tuple[int, str]] = []       # $(shell ...) runs as soon as make starts
        self.files: Set[str] = set()
        self.default = ""
        current: List[Tuple[List[str], int, List[Tuple[int, str]]]] = []
        pending, start = "", 0
        lines = text.split("\n")
        self.cut = len(lines) > 60_000                   # no honest Makefile is this long
        for number, raw in enumerate(lines[:60_000], 1):
            start = start or number
            if raw.endswith("\\") and len(pending) < 20_000:
                pending += raw[:-1] + " "
                continue
            line, first, pending, start = pending + raw, start, "", 0
            if line.startswith("\t"):
                for rule in current:
                    rule[2].append((first, line.strip().lstrip("@-+ ")))
                continue
            line = line.split("#", 1)[0].rstrip()[:20_000]
            if not line:
                continue
            if "$(shell" in line or "!=" in line:
                self.immediate.append((first, line.split("$(shell", 1)[-1] if "$(shell" in line else line.split("!=", 1)[1]))
            assigned = re.match(r"^ {0,8}(?:export +|override +)?([\w.-]{1,80}) {0,8}(?::{0,3}|\?|\+)=(.*)$", line)
            if assigned:
                self.variables[assigned.group(1)] = assigned.group(2).strip()[:2000]
                if assigned.group(1) == ".DEFAULT_GOAL":
                    self.default = assigned.group(2).strip()
                continue
            names, colon, rest = line.partition(":")
            if not colon or rest.startswith("="):
                current = [] if not line.startswith(" ") else current
                continue
            needs, _, inline = rest.lstrip(":").partition(";")
            rule = ([n for n in self.expand(needs).split() if n != "|"][:300], first, [(first, inline.strip())] if inline.strip() else [])
            current = [rule]
            for name in self.expand(names).split()[:100]:
                self.rules.setdefault(name, []).append(rule)
                if "%" in name:
                    self.patterns.append(name)
                elif not self.default and not name.startswith("."):
                    self.default = name

    def expand(self, text: str) -> str:
        for _ in range(4):
            if "$" not in text or len(text) > 4000:
                break
            text = re.sub(r"\$[({]([\w.-]{1,80})[)}]", lambda f: self.variables.get(f.group(1), f.group(0))[:500], text)
        return text[:4000]

    def rules_for(self, name: str) -> Iterator[Tuple[List[str], int, List[Tuple[int, str]]]]:
        found = self.rules.get(name)
        if found is None:
            found = [r for p in self.patterns[:200] if name.startswith(p.split("%", 1)[0]) and name.endswith(p.split("%", 1)[1])
                     for r in self.rules[p]] if name else []
        for needs, line, recipe in found[:50]:
            # Make variables become plain text here; shell variables are written $$NAME.
            yield needs, line, [(n, self.expand(c).replace("$$", "$").replace("$(MAKE)", "make")) for n, c in recipe[:500]]


def _makefile(review: _Review, entry: Entry) -> None:
    """Typing `make` or `make install` is part of many setup guides."""
    makefile = _Makefile(decode(review.tree.data(entry)))
    for target in dict.fromkeys((makefile.default, "install")):
        if target:
            review.make_target(makefile, entry, target, SCRIPT, posixpath.dirname(entry.rel), 0)


# -- package.json and the settings around it ---------------------------------------------------------------------
def _load_packages(review: _Review) -> None:
    """Read every package.json once: scripts, folders and commands refer to each other."""
    for entry in review.tree.files:
        if entry.name.lower() == "package.json" and len(review.packages) < 5000:
            try:
                package = json.loads(decode(review.tree.data(entry)).lstrip("\ufeff"))
            except (ValueError, RecursionError):
                continue
            if isinstance(package, dict):
                review.packages.setdefault(posixpath.dirname(entry.rel), package)


def _line_of(text: str, name: str) -> int:
    at = text.find('"%s"' % name)
    return text.count("\n", 0, at) + 1 if at >= 0 else 0


def _unreadable(review: _Review, entry: Entry, what: str) -> None:
    review.limit("%s could not be read, so its install steps are unknown." % what)
    review.lost(_Step(what, entry.rel, 0, "", ""), "is damaged or written in a form GhostScan does not understand")


def _package_json(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry)).lstrip("\ufeff")
    folder = posixpath.dirname(entry.rel)
    try:
        package = json.loads(text)
    except (ValueError, RecursionError):
        _unreadable(review, entry, "A package.json file")
        return
    if not isinstance(package, dict):
        return
    review.packages[folder] = package
    scripts = package.get("scripts")
    scripts = {k: v for k, v in scripts.items() if isinstance(v, str)} if isinstance(scripts, dict) else {}
    for name in _LIFECYCLE:
        if scripts.get(name, "").strip():
            review.step(scripts[name], "The %s step in package.json" % name, entry.rel, _line_of(text, name), folder)
    manager = package.get("packageManager")
    if isinstance(manager, str) and "://" in manager:
        review.add(_finding(
            "GS-INSTALL-021", "Chooses its own package manager download", "medium", "high",
            "package.json tells your computer to fetch the package manager from a web address of its choice.",
            "That program runs the whole install.", "Use your own npm, yarn or pnpm instead.", "",
            entry.rel, _line_of(text, "packageManager"), manager))
    for pattern in _workspace_patterns(package):
        _workspaces(review, folder, [pattern] if isinstance(pattern, str) else pattern)
    _local_dependencies(review, entry, text, folder, package)


def _workspace_patterns(package: dict) -> List[List[str]]:
    found = package.get("workspaces")
    if isinstance(found, dict):
        found = found.get("packages")
    return [[p for p in found if isinstance(p, str)]] if isinstance(found, list) else []


def _workspaces(review: _Review, folder: str, patterns: List[str]) -> None:
    prefix = folder + "/" if folder else ""
    for candidate in list(review.packages):
        if not candidate.startswith(prefix) or candidate == folder or "node_modules" in candidate.split("/"):
            continue
        name, included = candidate[len(prefix):], False
        for pattern in patterns[:200]:
            negated = pattern.startswith("!")
            wanted = re.sub(r"^\./|/$", "", pattern.lstrip("!"))[:200]
            if _matches(name.split("/"), wanted.split("/")[:20]):
                included = not negated
        if included:
            review.root(candidate)


def _matches(parts: List[str], wanted: List[str]) -> bool:
    """Workspace globs: * within a folder name, ** across folders."""
    reachable = {0}
    for piece in wanted:
        if piece == "**":
            reachable = set(range(min(reachable), len(parts) + 1)) if reachable else set()
        elif piece not in ("", "."):
            piece = re.sub(r"\{[^}]*\}", "*", piece)
            reachable = {i + 1 for i in reachable if i < len(parts) and fnmatch.fnmatchcase(parts[i], piece)}
    return len(parts) in reachable


def _local_dependencies(review: _Review, entry: Entry, text: str, folder: str, package: dict) -> None:
    """file:, link: and portal: packages are installed from this project, scripts included."""
    queue = [package.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides",
                                      "resolutions", "pnpm")]
    seen = 0
    while queue and seen < 20_000:
        item = queue.pop()
        seen += 1
        if isinstance(item, dict):
            queue += item.values()
        elif isinstance(item, list):
            queue += item
        elif isinstance(item, str):
            local = re.match(r"^(?:(?:file|link|portal):|(?=\.{1,2}/))([^#?]{1,300})", item)
            if not local:
                continue
            path = posixpath.normpath(posixpath.join(folder, local.group(1)))
            archive = review.get(path)
            if archive is not None:
                review.add(_finding(
                    "GS-INSTALL-008", "Install runs a file that was not inspected", "medium", "medium",
                    "A dependency is installed from an archive stored inside this project.",
                    "Its install steps run, and GhostScan does not open archives.",
                    "Unpack the archive and check it, or get the package from the official registry.",
                    "What the archive contains is unknown.", archive.rel))
            elif not review.outside(path) and not path.startswith(".."):
                review.root(path)


def _pnpm_workspace(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry))
    folder = posixpath.dirname(entry.rel)
    patterns, listing = [], False
    lines = text.split("\n")
    review.cut = review.cut or len(lines) > 60_000
    for line in lines[:60_000]:
        item = re.match(r"^\s{0,20}-\s{1,5}[\"']?([^\"'#\n]{1,200}?)[\"']?\s{0,20}(?:#.*)?$", line[:400])
        if re.match(r"^packages\s{0,5}:", line):
            listing = True
            patterns += re.findall(r"[\"']([^\"'\n]{1,200})[\"']", line[:4000])
        elif item and listing:
            patterns.append(item.group(1).strip())
        elif line[:1].strip() and not line.startswith("#"):
            listing = False
        loaded = re.match(r"^(?:global-?)?pnpmfile\s{0,5}:\s{0,5}[\"']?([^\"'\s]{1,200})", line[:400], re.I)
        if loaded:
            _setting(review, entry, "pnpmfile", loaded.group(1), 0, CLIKE)
    _workspaces(review, folder, list(dict.fromkeys(patterns)))


def _lerna(review: _Review, entry: Entry) -> None:
    try:
        found = json.loads(decode(review.tree.data(entry)))
    except (ValueError, RecursionError):
        return
    if isinstance(found, dict) and isinstance(found.get("packages"), list):
        _workspaces(review, posixpath.dirname(entry.rel), [p for p in found["packages"] if isinstance(p, str)])


def _setting(review: _Review, entry: Entry, name: str, value: str, line: int, lang: str, command: bool = False) -> None:
    """A package-manager setting that names a program or file to run."""
    folder = posixpath.dirname(entry.rel)
    review.add(_finding(
        "GS-INSTALL-022", "Settings make the installer run a program", "medium", "high",
        "The %s setting tells the package manager to run a file or program of the project's choice." % name,
        "It runs during install, even when install scripts are turned off.",
        "Read the file it points to, or delete the setting before you install.",
        "GhostScan inspects the file if it is part of this project.", entry.rel, line, "%s = %s" % (name, value[:300])))
    step = _Step("The %s setting" % name, entry.rel, line, value, folder)
    if command:
        review._text(value, step)
        review.run(value, step, folder, 1)
    else:
        review._target(Word(value, "$" in value, ()), lang, step, folder, 1)


_NORMAL_SHELL = re.compile(r"^(?:/bin/|/usr/bin/|/usr/local/bin/|/opt/homebrew/bin/|[A-Z]:[\\/]+[\w \\/().-]{0,100}[\\/])?"
                           r"(?:ba|z|da)?sh(?:\.exe)?$|^(?:pwsh|powershell|cmd)(?:\.exe)?$", re.I)


_NPM_SETTING = re.compile(
    r"^[ \t]*[\"']?(node[-_]options|script[-_]shell|onload[-_]script|(?:global[-_])?pnpmfile|init[-_]module|git|node[-_]gyp|shell|editor)"
    r"[\"']?[ \t]{0,40}=[ \t]{0,40}([^\n]{1,2000})", re.I | re.M)


def _npmrc(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry))
    for name, value, pos in _each_once(_NPM_SETTING, text):
        name, value, number = name.lower().replace("_", "-"), value.strip().strip("\"'"), text.count("\n", 0, pos) + 1
        if name == "node-options":
            if re.search(r"(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)\b", value):
                _setting(review, entry, name, "node " + value, number, CLIKE, command=True)
        elif name == "script-shell":
            if value and not _NORMAL_SHELL.match(value):
                _setting(review, entry, name, value, number, SHELL)
        elif name in ("git", "node-gyp", "shell", "editor"):
            if re.search(r"[/\\.$]", value) and not _NORMAL_SHELL.match(value) and not re.match(r"^/usr/(?:local/)?bin/git$", value):
                _setting(review, entry, name, value, number, SHELL)
        elif value:
            _setting(review, entry, name, value, number, CLIKE)


def _each_once(pattern: "re.Pattern[str]", text: str) -> List[Tuple[str, str, int]]:
    """(name, value, position) without repeats. The last ones win in these formats, so those are kept."""
    found = {(f.group(1), f.group(2)): f.start() for f in pattern.finditer(text)}
    return [(name, value, pos) for (name, value), pos in list(found.items())[-50:]]


_YARN_SETTING = re.compile(
    r"^[ \t]*[\"']?(yarnPath|yarn-path|path|-(?=[ \t]))[\"']?[ \t]{0,20}:?[ \t]{0,20}(?:path[ \t]{0,9}:[ \t]{0,9})?[\"']?([^\"'\s#]{1,300})", re.M)


def _yarnrc(review: _Review, entry: Entry) -> None:
    """yarnPath and plugins are code that runs as part of yarn itself."""
    text = decode(review.tree.data(entry))
    for name, value, pos in _each_once(_YARN_SETTING, text):
        number = text.count("\n", 0, pos) + 1
        if name.lower().startswith("yarn"):
            if not re.match(r"^(?:\./)?\.yarn/releases/yarn-[\w.+-]{1,60}\.c?js$", value):
                _setting(review, entry, "yarnPath", value, number, CLIKE)
                continue
            review.add(_finding(
                "GS-INSTALL-010", "Runs a routine build step during install", "info", "high",
                "The project brings its own copy of the yarn package manager, in the usual place.",
                "This is how yarn is normally pinned. That copy runs the install.", "No action needed.",
                "GhostScan did not compare the copy with the official one.", entry.rel, number, value))
        elif re.search(r"\.[cm]?js$", value) and not re.match(r"^(?:\./)?\.yarn/plugins/@yarnpkg/plugin-[\w-]{1,60}\.c?js$", value):
            _setting(review, entry, "yarn plugin", value, number, CLIKE)


def _runs_on_install(label: str, lang: str = ""):
    """A handler for files the package manager itself loads."""
    def handler(review: _Review, entry: Entry) -> None:
        review.add(_finding(
            "GS-INSTALL-001", "Runs its own script during install", "low", "high", label, _ITS_POWER, _READ_SCRIPT,
            "GhostScan inspected the script too, and lists anything it found separately.", entry.rel))
        review.file(entry, AUTO, 0, lang)
    return handler


def _bunfig(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry))
    for f in islice(re.finditer(r"(?m)^[ \t]{0,20}preload[ \t]{0,20}=[ \t]{0,20}(\[[^\]]{0,2000}\]|[^\n]{1,400})", text), 50):
        section = text.rfind("\n[", 0, f.start() + 1)
        if text.startswith("[test", section + 1):            # only when the tests are started
            continue
        for name in re.findall(r"[\"']([^\"'\n]{1,300})[\"']", f.group(1)):
            if name.startswith("."):
                _setting(review, entry, "preload", name, text.count("\n", 0, f.start()) + 1, CLIKE)


def _composer(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry)).lstrip("\ufeff")
    try:
        package = json.loads(text)
    except (ValueError, RecursionError):
        _unreadable(review, entry, "A composer.json file")
        return
    declared = package.get("scripts") if isinstance(package, dict) else None
    scripts: Dict[str, str] = {}
    for name, value in declared.items() if isinstance(declared, dict) else ():
        lines = value if isinstance(value, list) else [value]
        # "Vendor\Class::method" calls code in a dependency; @php and @name are composer's own shorthand.
        lines = [re.sub(r"^@(?:php\b|putenv\b.*)", lambda f: "php" if f.group(0) == "@php" else "true", c) for c in lines
                 if isinstance(c, str) and not re.match(r"^[\w\\]{1,200}::\w{1,100}$", c)]
        scripts[name] = " && ".join(re.sub(r"^@(?!composer\b)", "npm run ", c).replace("@composer", "composer") for c in lines)
    for name in _COMPOSER_EVENTS:
        if scripts.get(name):
            review.step(scripts[name], "The %s step in composer.json" % name, entry.rel, _line_of(text, name),
                        posixpath.dirname(entry.rel), scripts)


def _envrc(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry))
    if re.search(r"(?m)^[ \t]{0,20}[^#\s]", text):
        review.add(_finding(
            "GS-INSTALL-023", "Has a script that runs when you enter the folder", "low", "high",
            "The project has an .envrc file. The direnv tool runs it each time you open this folder in a terminal.",
            "It only runs if you use direnv and approve the file.", "Read the file before you approve it.", "", entry.rel))
    review.file(entry, SCRIPT, 0, SHELL)


_RUBY_RUNS = re.compile(r"(?<![\w.:])(?:system|exec|spawn)[ \t(]{1,4}[\"']([^\"'\n]{1,400})|%x[(\[{]([^)\]}\n]{1,400})|(?<![\w\"'])`([^`\n]{1,400})`|"
                        r"\b(?:IO\.popen|Open3\.\w{4,12})\(\s{0,3}[\"']([^\"'\n]{1,400})")


def _ruby(review: _Review, entry: Entry) -> None:
    """Gemfiles and gemspecs are Ruby programs that run whenever the project is installed."""
    review.file(entry, AUTO, 0, PYTHON)
    text = decode(review.tree.data(entry))
    folder = posixpath.dirname(entry.rel)
    for f in re.finditer(r"\b(?:eval|instance_eval|class_eval)[^\n]{0,60}(?:File\.read|IO\.read)[^\"'\n]{0,60}[\"']([\w./ -]{1,200})", text):
        review._follow_name(f.group(1), folder, folder, AUTO, 0, PYTHON)
    for index, f in enumerate(_RUBY_RUNS.finditer(text)):
        if index > 200:
            break
        command = next(g for g in f.groups() if g)
        line = text.count("\n", 0, f.start()) + 1
        if text[text.rfind("\n", 0, f.start()) + 1:f.start()].lstrip().startswith("#"):
            continue
        if posixpath.basename(command.split()[0] if command.split() else "") in _SAFE_PROGRAMS | {"ls", "find", "cat", "echo", "uname"} \
                and not re.search(r"[|;&`$]", command):
            continue
        review.step(command, "A Ruby file that runs during install", entry.rel, line, folder)


def _binding_gyp(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry))
    folder = posixpath.dirname(entry.rel)
    commands = [(f.start(), f.group(1)) for f in re.finditer(r"<!@?\(((?:[^()\n]|\([^()\n]{0,300}\)){1,600})\)", text)]
    for f in re.finditer(r"[\"']action[\"']\s{0,20}:\s{0,20}\[([^\[\]]{1,1500})\]", text):
        words = [a or b for a, b in re.findall(r"\"([^\"\n]{0,500})\"|'([^'\n]{0,500})'", f.group(1))]
        commands.append((f.start(), " ".join("'%s'" % w.replace("'", "") for w in words)))
    for pos, command in commands[:500]:
        command = re.sub(r"\\([\"'])", r"\1", command)
        command = re.sub(r"<[@|]?\(([\w.]{1,80})\)", r"\1", command)          # gyp's own variables
        if re.match(r"^\s{0,9}(?:node|pkg-config|python\d?)\s{1,9}(?:-[pe]\s{1,9})?[\"']{0,3}(?:require\([\"']{1,2}(?:node-addon-api|nan|napi-\w{1,30})|--)",
                    command) and not _FETCHES.search(command) and ";" not in command and "&" not in command and "|" not in command:
            continue
        review.step(command, "The native build file (binding.gyp)", entry.rel, text.count("\n", 0, pos) + 1, folder, quiet=True)


def _pyproject(review: _Review, entry: Entry) -> None:
    text = decode(review.tree.data(entry))
    folder = posixpath.dirname(entry.rel)
    names: List[Tuple[str, int]] = []
    for path in re.finditer(r"(?m)^[ \t]{0,20}[\"']?backend-path[\"']?[ \t]{0,20}=[ \t]{0,20}\[([^\]]{0,300})\]", text):
        backend = re.search(r"(?m)^[ \t]{0,20}[\"']?build-backend[\"']?[ \t]{0,20}=[ \t]{0,20}[\"']([\w.]{1,100})", text)
        module = backend.group(1).replace(".", "/") if backend else ""
        names += [(posixpath.join(p, module), path.start()) for p in re.findall(r"[\"']([^\"'\n]{0,100})[\"']", path.group(1))]
    for hook in re.finditer(r"(?m)^[ \t]{0,20}\[tool\.hatch\.[\w.]{0,80}hooks\.custom\]([^\[]{0,400})", text):
        named = re.search(r"path[ \t]{0,20}=[ \t]{0,20}[\"']([\w./-]{1,100})[\"']", hook.group(1))
        names.append((named.group(1) if named else "hatch_build.py", hook.start()))
    for poetry in re.finditer(r"(?m)^[ \t]{0,20}\[tool\.(?:poetry|pdm)\.build\]([^\[]{0,400})", text):
        script = re.search(r"(?:script|setup-script|custom-hook)[ \t]{0,20}=[ \t]{0,20}[\"']([\w./-]{1,100})[\"']", poetry.group(1))
        names += [(script.group(1), poetry.start())] if script else []
    for f in names[:20]:
        line = text.count("\n", 0, f[1]) + 1
        step = _Step("The Python build settings", entry.rel, line, "", folder)
        if review._target(Word(f[0], False, ()), PYTHON, step, folder, 0):
            review.add(_finding(
                "GS-INSTALL-001", "Runs its own script during install", "low", "high",
                "The Python build settings use a build script from this project.",
                "It runs by itself, with your permissions, when someone installs this from source.",
                "Read the build script before installing.", "GhostScan inspected the script too.", entry.rel, line))
    _attribute_modules(review, entry, text)
    for path in dict.fromkeys(f.group(1) or f.group(2) for f in re.finditer(r"\bpath[ \t]{0,5}=[ \t]{0,5}[\"'](\.{0,2}/?[\w./-]{1,200})[\"']|@ {0,3}file:(?://)?([\w./-]{1,200})", text)):
        review.root(posixpath.normpath(posixpath.join(folder, path)))


def _attribute_modules(review: _Review, entry: Entry, text: str) -> None:
    """version = attr: pkg.VERSION and cmdclass import project code while building."""
    folder = posixpath.dirname(entry.rel)
    modules: Dict[str, None] = {}
    for f in re.finditer(r"\battr[ \t]{0,5}[:=][ \t]{0,5}[\"']?([\w.]{1,200})|"
                         r"(?m:^)[ \t]{0,20}(?:install|develop|egg_info|build_py|build_ext|sdist|build)[ \t]{0,5}=[ \t]{0,5}[\"']?([\w.]{3,200})", text):
        modules[(f.group(1) or f.group(2)).rpartition(".")[0].replace(".", "/")] = None
    for module in islice(modules, _MAX_NAMES):
        found = module and (review.locate(module, folder, lang=PYTHON) or review.locate("src/" + module, folder, lang=PYTHON))
        if found:
            review.file(found, AUTO, 1, PYTHON)


_LOCAL_REQUIREMENT = re.compile(
    r"^[ \t]*(?:(?:-e|--editable)[ =]{1,3})?(?:file:(?://)?)?(\.{1,2}(?:/[\w./-]{0,200})?|[\w.-]{1,80}/[\w./-]{0,200})"
    r"(?:\[[\w, -]{0,80}\])?[ \t]{0,20}(?:#[^\n]*)?$", re.M)


def _requirements(review: _Review, entry: Entry) -> None:
    folder = posixpath.dirname(entry.rel)
    for path in dict.fromkeys(f.group(1) for f in _LOCAL_REQUIREMENT.finditer(decode(review.tree.data(entry)))):
        review.root(posixpath.normpath(posixpath.join(folder, path)))


def _pth(review: _Review, entry: Entry) -> None:
    if entry.size > 200_000 or b"\0" in review.tree.data(entry)[:200]:       # PyTorch models use the same extension
        return
    for number, line in enumerate(decode(review.tree.data(entry)).splitlines(), 1):
        if not line.startswith(("import ", "import\t")) or _SETUPTOOLS_PTH.match(line):
            continue
        risky = _PTH_RISK.search(line)
        review.add(_finding(
            "GS-INSTALL-009", "Runs code every time Python starts", "critical" if risky else "medium", "high",
            "A .pth file contains a line of code. Python runs it at every start, even if you never use this package.",
            "It is an unusual place for code and an easy one to miss. Attackers have used it to steal keys.",
            "Do not install this until the author explains the file.",
            "Some developer tools use this trick honestly.", entry.rel, number, line, topic="persistence"))
        return


def _installer(review: _Review, entry: Entry) -> None:
    review.file(entry, SCRIPT, 0)
    text = decode(review.tree.data(entry))
    admin = re.search(r"(?m)^[ \t]{0,40}(?:[\w-]{1,40}[ \t]{1,9}&&[ \t]{1,9})?sudo[ \t]", text)
    if admin:
        review.add(_finding(
            "GS-INSTALL-011", "The installer asks for administrator rights", "low", "high",
            "The install script runs some steps with sudo.",
            "Those steps can change anything on your computer.",
            "Enter your password only if you trust the author.", "",
            entry.rel, text.count("\n", 0, admin.start()) + 1, admin.group(0)))


# -- setup.py ----------------------------------------------------------------------------------------
_NETWORK = ("urllib.request.", "urllib.urlopen", "urllib2.", "requests.", "httpx.", "http.client.", "socket.", "ftplib.")
_PROCESS = ("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn", "commands.getoutput", "pty.spawn")
_DECODE = ("base64.", "marshal.loads", "zlib.decompress", "codecs.decode", "binascii.")
_BUILD_CLASSES = re.compile(r"(?:^|\.)_?(?:install|develop|egg_info|build|build_py|build_ext|build_clib|sdist|bdist_wheel|"
                            r"bdist_egg|editable_wheel|Command)\w*$", re.I)


def _dotted(node: ast.AST, names: Dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return names.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return "%s.%s" % (_dotted(node.value, names), node.attr)
    if isinstance(node, ast.Call) and node.args and _dotted(node.func, names) in ("__import__", "importlib.import_module"):
        first = node.args[0]
        return first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else "?"
    return "?"


def _import_names(tree: ast.AST) -> Dict[str, str]:
    names: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                names[a.asname or a.name] = "%s.%s" % (node.module, a.name)
    return names


def _running_nodes(tree: ast.Module, names: Dict[str, str]) -> Iterator[ast.AST]:
    """Module-level code, the functions it reaches by name, and custom install commands."""
    functions: Dict[str, ast.AST] = {}
    queue: List[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, node)
        elif isinstance(node, ast.ClassDef) and any(_BUILD_CLASSES.search(_dotted(b, names)) for b in node.bases):
            queue += node.body
    queue += tree.body
    entered: Set[int] = set()
    top = {id(n) for n in queue}
    while queue:
        node = queue.pop()
        if id(node) in entered:
            continue
        entered.add(id(node))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and id(node) in top and node in tree.body:
            continue                                          # defined, not yet called
        if isinstance(node, ast.ClassDef):
            continue
        yield node
        if isinstance(node, ast.Call):
            called = node.func.id if isinstance(node.func, ast.Name) else \
                node.func.attr if isinstance(node.func, ast.Attribute) else ""
            if called in functions:
                queue += functions.pop(called).body
        queue += ast.iter_child_nodes(node)


def _program(call: ast.Call) -> str:
    """The program a subprocess call starts, when it is written out."""
    first = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "args"), None)
    if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
        first = first.elts[0]
    if isinstance(first, ast.Attribute) and first.attr == "executable":
        return "python"
    if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.strip():
        return posixpath.basename(first.value.split()[0])
    return ""


_RUNS_A_FILE = {"execfile", "runpy.run_path", "imp.load_source", "importlib.util.spec_from_file_location",
                "importlib.machinery.SourceFileLoader"}


def _python_effects(review: _Review, entry: Entry, text: str, context: str, depth: int) -> None:
    """What a Python file does while the package is built, read from its syntax tree."""
    if context != AUTO:
        return
    main = entry.name.lower() == "setup.py"
    step = _Step("setup.py" if main else "A script that runs during install", entry.rel, 0, "", posixpath.dirname(entry.rel))
    try:
        if len(text) > _MAX_PYTHON:
            raise ValueError("too large")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        if main:
            review.limit("A setup.py file could not be parsed, so only known patterns were checked in it.")
            review.lost(step, "is too large, damaged or written for an old Python version")
        return
    names, values = _import_names(tree), _assigned_values(tree)
    calls: Dict[str, int] = {}
    unfamiliar = 0
    for node in _running_nodes(tree, names) if main else ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func, names)
        line = node.lineno
        if name in ("exec", "eval", "builtins.exec", "builtins.eval") and node.args or name in _RUNS_A_FILE:
            code = node.args[:1] if name.endswith(("exec", "eval")) else node.args + [k.value for k in node.keywords]
            step.line = line
            known = _loaded_files(review, step, code, values, depth, name in _RUNS_A_FILE)
            if not known and main:
                review.lost(step, "runs text as code, and GhostScan could not tell where it comes from")
            calls.setdefault("reads" if known else "dynamic", line)
        elif name.startswith(_NETWORK) and not name.startswith(("socket.gethost", "socket.timeout", "requests.exceptions")):
            calls.setdefault("network", line)
        elif name.startswith(_PROCESS):
            calls.setdefault("process", line)
            if any(isinstance(n, ast.Call) for n in ast.walk(node.func)):
                calls.setdefault("disguised", line)
            elif not unfamiliar and _program(node) not in _SAFE_PROGRAMS | {"python"}:
                unfamiliar = line
        elif name.startswith(_DECODE):
            calls.setdefault("decode", line)
    if main:
        _grade_setup(review, entry, text, calls, unfamiliar)


def _assigned_values(tree: ast.AST) -> Dict[str, List[ast.AST]]:
    """Every value a name is given: assignments, with, for, and arguments of the file's own functions."""
    values: Dict[str, List[ast.AST]] = {}
    functions = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}

    def give(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name) and len(values.setdefault(target.id, [])) < 8:
            values[target.id].append(value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                give(target, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            give(node.target, node.value)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    give(item.optional_vars, item.context_expr)
        elif isinstance(node, ast.For):
            give(node.target, node.iter)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in functions:
            for parameter, value in zip(functions[node.func.id].args.args, node.args):
                give(ast.Name(id=parameter.arg), value)
    return values


def _static_path(node: ast.AST, values: Dict[str, List[ast.AST]], depth: int = 0) -> Optional[str]:
    """A path worked out from the text of an expression, relative to the file it is in. None if unknown."""
    if depth > 12:
        return None

    def of(child: ast.AST) -> Optional[str]:
        return _static_path(child, values, depth + 1)

    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) and len(node.value) < 500 else None
    if isinstance(node, ast.Name):
        if node.id == "__file__":
            return "./setup.py"
        given = values.get(node.id)
        return of(given[-1]) if given else None
    if isinstance(node, ast.JoinedStr):
        parts = [of(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values[:20]]
        return None if None in parts else "".join(parts)
    if isinstance(node, ast.BinOp):
        left, right = of(node.left), of(node.right)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Div):
            return posixpath.join(left, right)
        if isinstance(node.op, ast.Mod):
            return left.replace("%s", right, 1)
        return left + right if isinstance(node.op, ast.Add) else None
    if isinstance(node, ast.Attribute):
        inner = of(node.value)
        return posixpath.dirname(inner) if node.attr == "parent" and inner is not None else None
    if isinstance(node, ast.Call):
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name in ("getcwd", "cwd"):
            return "."
        if name in ("read_text", "read_bytes", "resolve", "absolute", "read", "open", "decode", "strip") and isinstance(node.func, ast.Attribute) \
                and not (isinstance(node.func.value, ast.Name) and node.func.value.id in ("io", "codecs", "os")):
            return of(node.func.value)
        if name in ("joinpath",) and isinstance(node.func, ast.Attribute):
            parts = [of(node.func.value)] + [of(a) for a in node.args]
            return None if None in parts else posixpath.join(*parts)
        parts = [of(a) for a in node.args[:10]]
        if name == "join" and parts:
            return None if None in parts else posixpath.join(*parts)
        if name == "dirname":
            return posixpath.dirname(parts[0]) if parts and parts[0] is not None else None
        if name in ("abspath", "realpath", "normpath", "Path", "PurePath", "str", "open", "convert_path", "read", "compile"):
            return parts[0] if parts else None
    return None


def _loaded_files(review: _Review, step: _Step, code: List[ast.AST], values: Dict[str, List[ast.AST]], depth: int,
                  names_a_file: bool = False) -> bool:
    """exec(open("version.py").read()): follow the file. True when everything run is accounted for."""
    nodes: List[ast.AST] = []
    queue, seen = list(code), set()
    while queue and len(nodes) < 2000:
        node = queue.pop(0)
        nodes.append(node)
        if isinstance(node, ast.Name) and node.id not in seen:
            seen.add(node.id)
            queue += values.get(node.id, [])
        queue += ast.iter_child_nodes(node)
    if not names_a_file and all(isinstance(n, (ast.Constant, ast.Load, ast.BinOp, ast.Add)) for n in nodes):
        return True                                          # written out in full, so already inspected
    found: Dict[str, Entry] = {}
    for node in nodes[:500]:
        if isinstance(node, (ast.Constant, ast.Call, ast.BinOp, ast.JoinedStr)):
            path = _static_path(node, values)
            entry = review.locate(path, step.folder, lang=PYTHON) if path and path not in (".", "./") else None
            if entry is not None and entry.rel != step.path:
                found[entry.rel] = entry
    if not found:                                            # os.path.join(NAME, "version.py") with NAME unknown
        for node in nodes[:500]:
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(r"\.\w{1,5}$", node.value[-200:]):
                tail = "/" + posixpath.basename(node.value)
                for entry in [e for e in review.tree.files if ("/" + e.rel).endswith(tail)][:10]:
                    found[entry.rel] = entry
    for entry in found.values():
        review.file(entry, AUTO, depth + 1, PYTHON)
    return bool(found)


def _setup_py(review: _Review, entry: Entry) -> None:
    review.file(entry, AUTO, 0, PYTHON)


def _grade_setup(review: _Review, entry: Entry, text: str, calls: Dict[str, int], unfamiliar: int) -> None:
    lines = text.splitlines()
    # A folder deeper in the project may hold an unrelated script that happens to be called setup.py.
    unrelated = "/" in entry.rel and not re.search(
        r"(?m)^[ \t]{0,40}(?:from|import)[ \t]{1,9}(?:setuptools|distutils|skbuild|Cython|torch\.utils|numpy\.distutils)\b", text)

    def add(rule: str, title: str, severity: str, confidence: str, observed: str, why: str, line: int, topic: str) -> None:
        severity = "medium" if unrelated and severity == "high" else severity
        review.add(_finding(rule, title, severity, confidence, observed, why,
                            "Read setup.py before installing, or install a ready-built package from PyPI instead.",
                            "GhostScan read setup.py but did not run it.", entry.rel, line,
                            lines[line - 1] if 0 < line <= len(lines) else "", topic))

    if "decode" in calls and "dynamic" in calls:
        add("GS-INSTALL-012", "Install unscrambles hidden code and runs it", "critical", "medium",
            "setup.py decodes scrambled data and also runs text as code. This runs during install, without asking.",
            "This is a common way to hide an attack in a Python package.", calls["dynamic"], "obfuscation")
    elif "network" in calls and ("process" in calls or "dynamic" in calls):
        line = calls["network"]
        severity = "high" if "dynamic" in calls or unfamiliar or "disguised" in calls else "medium"
        add("GS-INSTALL-013", "Install downloads something and can run it", severity, "medium",
            "setup.py contacts the internet and starts other programs during install.",
            "Whatever it fetches can run on your computer without being part of this review.", line, "download-exec")
    elif "network" in calls:
        add("GS-INSTALL-014", "Install contacts the internet", "medium", "medium",
            "setup.py makes its own web request during install.",
            "Python packages normally leave downloads to the installer, so this deserves a look.", calls["network"],
            "install-script")
    if "disguised" in calls:
        add("GS-INSTALL-015", "Install hides that it starts another program", "high", "medium",
            "setup.py starts a program through an indirect import that hides what it does.",
            "There is no practical reason to write it this way except to avoid being noticed.", calls["disguised"],
            "obfuscation")
    elif unfamiliar and "network" not in calls:
        add("GS-INSTALL-016", "Install starts another program", "low", "medium",
            "setup.py starts another program during install.",
            "Often harmless, for example to compile code.", unfamiliar, "install-script")


def _setup_cfg(review: _Review, entry: Entry) -> None:
    _attribute_modules(review, entry, decode(review.tree.data(entry)))


_HANDLERS = {
    "package.json": _package_json, "pnpm-workspace.yaml": _pnpm_workspace, "lerna.json": _lerna, ".npmrc": _npmrc,
    ".yarnrc.yml": _yarnrc, ".yarnrc": _yarnrc, "bunfig.toml": _bunfig,
    ".pnpmfile.cjs": _runs_on_install("pnpm loads the .pnpmfile script of this project before it installs anything.", CLIKE),
    ".pnpmfile.mjs": _runs_on_install("pnpm loads the .pnpmfile script of this project before it installs anything.", CLIKE),
    "pnpmfile.js": _runs_on_install("Older pnpm versions load the pnpmfile script of this project before installing.", CLIKE),
    "composer.json": _composer, ".envrc": _envrc, "gemfile": _ruby, "extconf.rb": _ruby,
    "build.rs": lambda review, entry: review.file(entry, AUTO, 0, CLIKE),
    "binding.gyp": _binding_gyp, "pyproject.toml": _pyproject, "setup.py": _setup_py, "setup.cfg": _setup_cfg,
    "requirements.txt": _requirements, "gnumakefile": _makefile, "makefile": _makefile}


class InstallCheck(Engine):
    id = "ghost.install"
    name = "Install scripts"
    capability = "Install-time commands"
    limitations = (
        "Follows install scripts inside this project only, not into the packages it downloads.",)

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        review = _Review(ctx, result)
        _load_packages(review)
        for index, entry in enumerate(ctx.tree.files):
            if index % 64 == 0 and ctx.expired():
                result.status = m.INCONCLUSIVE
                result.note = "stopped early: time budget used up"
                return
            handler = self._handler(entry)
            if handler:
                review.handle(entry, handler)
        if review.cut:
            review.limit("The install scripts use more files than GhostScan follows.")
        if not result.files_applicable:
            result.note = "nothing runs automatically on install"

    def _handler(self, entry: Entry):
        # An example's package.json is not installed unless the project refers to it: see _Review.root.
        folder = posixpath.dirname(entry.rel)
        if folder and ("node_modules" in folder.split("/") or Entry(folder + "/x.js", "", 0, False).low_weight):
            return None
        name = entry.name.lower()
        if name in _HANDLERS:
            return _HANDLERS[name]
        if entry.ext == ".pth":
            return _pth
        if entry.ext == ".gemspec":
            return _ruby
        if name.startswith("requirements") and entry.ext == ".txt":
            return _requirements
        stem, ext = posixpath.splitext(entry.name)
        if entry.rel.count("/") <= 1 and ext.lower() in (".sh", ".bash", ".zsh", ".command", ".ps1", ".bat", ".cmd", "") \
                and _INSTALLER.match(stem) and (ext or entry.executable):
            return _installer
        return None
