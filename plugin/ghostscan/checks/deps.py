"""Where dependencies are downloaded from: public registries, or somewhere less usual."""
from __future__ import annotations

import json
import posixpath
import re
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

from .. import model as m
from ..engine import Context, Engine
from ..walk import Entry, Tree
from .mcp import (add, as_dict, host_kind, host_of, in_side_dir, line_of, literal_secret, parse_json,
                  strings, unparsed)

# -- known download hosts ---------------------------------------------------------
_REGISTRIES = {
    "registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "registry.npm.taobao.org",
    "cdn.npmmirror.com", "npm.pkg.github.com", "npm.jsr.io", "registry.bun.sh", "npm.fontawesome.com",
    "pypi.org", "test.pypi.org", "files.pythonhosted.org", "pypi.python.org", "download.pytorch.org",
    "pypi.nvidia.com", "data.pyg.org", "pypi.anaconda.org", "wheels.vllm.ai", "pypi.tuna.tsinghua.edu.cn",
    "mirrors.aliyun.com", "mirrors.cloud.tencent.com", "mirrors.tencent.com", "pypi.mirrors.ustc.edu.cn",
    "repo.huaweicloud.com", "pypi.doubanio.com", "mirror.baidu.com", "abetlen.github.io",
    "rubygems.org", "rubygems.pkg.github.com", "gems.rubyforge.org", "gem.fury.io", "crates.io",
    "index.crates.io", "static.crates.io", "cdn.sheetjs.com", "pkg.pr.new",
}
# Company package servers that need an account: unusual for a public project, not alarming.
_HOSTED = re.compile(
    r"\.(?:jfrog\.io|pkgs\.visualstudio\.com|cloudsmith\.io|gemfury\.com|amazonaws\.com|pkg\.dev)$|"
    r"^pkgs\.dev\.azure\.com$|^gitlab\.com$|^npm\.cloudsmith\.io$")
_GIT_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht", "gist.github.com",
              "codeload.github.com", "ssh.github.com"}
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "t.ly",
               "shorturl.at", "tiny.cc", "v.gd"}
_COMMIT = re.compile(r"(?<![0-9a-f])[0-9a-f]{7,40}(?![0-9a-f])")
_VERSION = re.compile(r"\d+\.\d+")


class Source(NamedTuple):
    """A dependency that does not come from the usual registry."""
    kind: str           # "insecure", "git", "url", "alias"
    pin: str            # "commit", "tag" or ""
    text: str


class Dep(NamedTuple):
    name: str
    source: Optional[Source]    # None: a public registry, or part of the project itself
    dev: bool = False
    local: bool = False


def _pin(ref: str) -> str:
    if _COMMIT.fullmatch(ref):
        return "commit"
    return "tag" if _VERSION.search(ref) else ""


def _host(url: str) -> str:
    if re.match(r"[\w.-]+@[\w.-]+:", url):          # git@github.com:owner/repo
        return url.split("@", 1)[1].split(":", 1)[0].lower()
    return host_of(re.sub(r"^git\+", "", url))


def _unsafe(url: str) -> bool:
    """No encryption, a bare address, or a link that hides where it goes."""
    host = _host(url)
    if host_kind(host) in ("local", "private"):
        return False
    return bool(re.match(r"(?:git\+)?http://", url)) or host_kind(host) == "ip" or host in _SHORTENERS


def classify_url(url: str) -> Optional[Source]:
    """What to make of a dependency given as a git or web address."""
    url = url.strip()
    ref = url.split("#", 1)[1] if "#" in url else ""
    if _unsafe(url):
        return Source("insecure", "", url)
    base = url.split("#", 1)[0]
    is_git = base.startswith(("git+", "git://", "git@", "ssh://")) or base.endswith(".git")
    if is_git:
        at = re.search(r"(?:\.git|/[\w.-]+/[\w.-]+?)@([^@/]+(?:/[^@/]+)?)$", base)
        if at:                                       # pip style: ...repo.git@ref
            ref = at.group(1)
        return Source("git", _pin(re.sub(r"^semver:", "", ref)), url)
    host = _host(base)
    if host in _REGISTRIES or _HOSTED.search(host) or host_kind(host) == "local":
        return None
    if host in _GIT_HOSTS:
        if re.fullmatch(r"https://[\w.]+/[\w.-]+/[\w.-]+/?", base):      # a repository page
            return Source("git", _pin(ref), url)
        found = re.search(r"/(?:archive|tar\.gz|zip|tarball|zipball|download|releases/download)/(?:refs/(?:tags|heads)/)?([^/]+)", base)
        name = re.sub(r"\.(?:tar\.gz|tgz|zip)$", "", found.group(1)) if found else ""
        return Source("git", _pin(name) or ("tag" if _VERSION.search(base) else ""), url)
    return Source("url", "", url)


# -- npm --------------------------------------------------------------------------
def _npm_dep(name: str, spec: str, dev: bool) -> Dep:
    spec = spec.strip()
    if spec.startswith(("workspace:", "file:", "link:", "portal:", "patch:", ".", "/", "~/")):
        return Dep(name, None, dev, local=True)
    if spec.startswith("npm:"):
        target = re.match(r"npm:(@?[^@]*)", spec)
        other = target.group(1) if target else ""
        same = not other or other == name or other.split("/")[-1] in name or name.split("/")[-1] in other
        return Dep(name, None if same else Source("alias", "", "%s: %s" % (name, spec)), dev)
    short = re.match(r"(?:(?:github|gitlab|bitbucket|gist):)?([\w.-]+/)?[\w.-]+(?:#(.*))?$", spec)
    if short and (short.group(1) or re.match(r"(?:github|gitlab|bitbucket|gist):", spec)):
        ref = re.sub(r"^semver:", "", short.group(2) or "")
        return Dep(name, Source("git", _pin(ref), "%s: %s" % (name, spec)), dev)
    if "://" in spec or spec.startswith("git@"):
        return Dep(name, classify_url(spec), dev)
    return Dep(name, None, dev)


def package_json(text: str) -> Iterator[Dep]:
    data = as_dict(parse_json(text))
    for group, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
        for name, spec in as_dict(data.get(group)).items():
            if isinstance(spec, str):
                yield _npm_dep(name, spec, dev)


# -- Python -----------------------------------------------------------------------
def _pep508(requirement: str, dev: bool) -> Dep:
    requirement = requirement.strip()
    direct = re.match(r"([\w.-]+)\s*(?:\[[^\]]{0,200}\])?\s*@\s*(\S+)", requirement)
    if direct:
        url = direct.group(2)
        if url.startswith("file:") or "://" not in url:
            return Dep(direct.group(1), None, dev, local=True)
        return Dep(direct.group(1), classify_url(url), dev)
    return Dep(re.split(r"[^\w.-]", requirement, maxsplit=1)[0], None, dev)


def requirements(text: str, dev: bool = False) -> Iterator[Dep]:
    for line in text.splitlines():
        line = re.sub(r"(?:^|\s)#.*$", "", line).strip()
        line = re.sub(r"^(?:-e|--editable)[\s=]+", "", line)
        if not line or line.startswith("-"):
            continue
        if re.match(r"(?:git\+|https?://|git@|git://)", line):
            egg = re.search(r"#.*?\begg=([\w.-]+)", line)
            url = line.split()[0]
            yield Dep(egg.group(1) if egg else url, classify_url(re.sub(r"#(?:egg|subdirectory|sha256)=.*", "", url)), dev)
        elif line.startswith((".", "/", "file:")):
            yield Dep(line, None, dev, local=True)
        else:
            yield _pep508(line, dev)


def _table_dep(name: str, spec: Any, dev: bool) -> Dep:
    """A TOML dependency: "1.2", {version=...}, {git=..., rev=...}, {path=...}, {url=...}."""
    if isinstance(spec, list):
        spec = next((s for s in spec if isinstance(s, dict) and ("git" in s or "url" in s)), None)
    spec = as_dict(spec)
    git = spec.get("git")
    if isinstance(git, str):
        if _unsafe(git):
            return Dep(name, Source("insecure", "", git), dev)
        ref = str(spec.get("rev") or spec.get("ref") or "")
        pin = _pin(ref) or ("commit" if spec.get("rev") else "tag" if spec.get("tag") else "")
        return Dep(name, Source("git", pin, git), dev)
    for key in ("url", "file"):
        if isinstance(spec.get(key), str) and "://" in spec[key]:
            return Dep(name, classify_url(spec[key]), dev)
    return Dep(name, None, dev, local="path" in spec or bool(spec.get("workspace")))


def _table(value: Any, dev: bool = False) -> Iterator[Dep]:
    for name, spec in as_dict(value).items():
        if name != "python":
            yield _table_dep(name, spec, dev)


def pyproject(text: str) -> Iterator[Dep]:
    data = parse_toml(text)
    project, tool = as_dict(data.get("project")), as_dict(data.get("tool"))
    found = [_pep508(r, False) for r in strings(as_dict(data.get("build-system")).get("requires"))]
    found += [_pep508(r, False) for r in strings(project.get("dependencies"))]
    for groups in (project.get("optional-dependencies"), data.get("dependency-groups"),
                   as_dict(tool.get("pdm")).get("dev-dependencies")):
        for group in as_dict(groups).values():
            found += [_pep508(r, True) for r in strings(group)]
    poetry = as_dict(tool.get("poetry"))
    found += _table(poetry.get("dependencies"))
    found += _table(poetry.get("dev-dependencies"), True)
    for group in as_dict(poetry.get("group")).values():
        found += _table(as_dict(group).get("dependencies"), True)
    # uv keeps the location of a listed dependency in a separate table.
    located = {d.name.lower(): d for d in _table(as_dict(tool.get("uv")).get("sources"))}
    for dep in found:
        extra = located.pop(dep.name.lower(), None)
        yield dep._replace(source=extra.source, local=extra.local) if extra and not dep.source else dep


def pipfile(text: str) -> Iterator[Dep]:
    data = parse_toml(text)
    yield from _table(data.get("packages"))
    yield from _table(data.get("dev-packages"), True)


def cargo(text: str) -> Iterator[Dep]:
    data = parse_toml(text)
    scopes = [data, as_dict(data.get("workspace"))]
    scopes += [as_dict(t) for t in as_dict(data.get("target")).values()]
    for scope in scopes:
        yield from _table(scope.get("dependencies"))
        yield from _table(scope.get("build-dependencies"))
        yield from _table(scope.get("dev-dependencies"), True)
    for registry in as_dict(data.get("patch")).values():
        yield from _table(registry)


# -- Go and Ruby ------------------------------------------------------------------
def go_mod(text: str) -> Iterator[Dep]:
    block = ""
    for line in text.splitlines():
        line = line.split("//", 1)[0].strip()
        opened = re.match(r"(require|replace)\s*\($", line)
        if opened:
            block = opened.group(1)
            continue
        if line == ")":
            block = ""
            continue
        word, _, rest = line.partition(" ")
        kind, body = (block, line) if block else (word, rest.strip())
        if kind == "require" and body:
            yield Dep(body.split()[0], None)
        elif kind == "replace" and "=>" in body:
            old, new = (side.split() for side in body.split("=>", 1))
            if old and new and not new[0].startswith((".", "/")) and new[0] != old[0]:
                yield Dep(old[0], Source("replace", "tag", body))


def gemfile(text: str) -> Iterator[Dep]:
    dev = False
    for line in text.splitlines():
        line = line.strip()
        group = re.match(r"group\s+([^#\n]{1,200}?)\s+do\b", line)
        if group:
            dev = bool(re.search(r":(?:development|test)\b", group.group(1)))
        elif line == "end":
            dev = False
        found = re.match(r"gem\s*\(?\s*['\"]([\w.-]+)['\"]([^#\n]*)", line)
        if not found:
            continue
        name, rest = found.groups()
        options = dict(re.findall(r":?(git|github|gitlab|bitbucket|ref|tag|branch|path|source)\s*(?:=>|:)\s*['\"]([^'\"]{1,300})['\"]", rest))
        where = options.get("git") or options.get("github") or options.get("gitlab") or options.get("bitbucket")
        if where and "://" in where and _unsafe(where):
            yield Dep(name, Source("insecure", "", where), dev)
        elif where:
            pin = "commit" if options.get("ref") else "tag" if options.get("tag") else ""
            yield Dep(name, Source("git", pin, "%s: %s" % (name, where)), dev)
        else:
            yield Dep(name, None, dev, local="path" in options)


# -- TOML, for Python versions without tomllib ---------------------------------------
_BARE = re.compile(r"[A-Za-z0-9_-]+")
_SPACE = re.compile(r"(?:[ \t\r\n]+|#[^\n]*)*")
_INLINE_SPACE = re.compile(r"[ \t]*")
_SCALAR = re.compile(r"[^\s,\]}#]+(?: \d\d:[\d:.]+Z?)?")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "e": "\x1b"}


class _MiniToml:
    """The part of TOML that manifests use. Raises ValueError on anything it cannot read."""

    def __init__(self, text: str):
        self.text = text.replace("\r\n", "\n")
        self.at = 0

    def skip(self, pattern: "re.Pattern" = _SPACE) -> str:
        self.at = pattern.match(self.text, self.at).end()
        return self.text[self.at:self.at + 1]

    def expect(self, token: str) -> None:
        if not self.text.startswith(token, self.at):
            raise ValueError("expected %s" % token)
        self.at += len(token)

    def parse(self) -> Dict[str, Any]:
        root: Dict[str, Any] = {}
        table = root
        while self.skip():
            if self.text.startswith("[[", self.at):
                self.at += 2
                path = self.keys()
                self.expect("]]")
                items = self.descend(root, path[:-1]).setdefault(path[-1], [])
                if not isinstance(items, list):
                    raise ValueError("not a list")
                table = {}
                items.append(table)
            elif self.text[self.at] == "[":
                self.at += 1
                path = self.keys()
                self.expect("]")
                table = self.descend(root, path)
            else:
                self.pair(table)
            if self.skip(_INLINE_SPACE) not in ("", "\n", "#"):
                raise ValueError("unexpected text after a value")
        return root

    def descend(self, table: Dict[str, Any], path: List[str]) -> Dict[str, Any]:
        for key in path:
            child = table.setdefault(key, {})
            if isinstance(child, list) and child:
                child = child[-1]
            if not isinstance(child, dict):
                raise ValueError("not a table")
            table = child
        return table

    def pair(self, table: Dict[str, Any]) -> None:
        path = self.keys()
        self.expect("=")
        self.skip(_INLINE_SPACE)
        self.descend(table, path[:-1])[path[-1]] = self.value()

    def keys(self) -> List[str]:
        path = []
        while True:
            start = self.skip(_INLINE_SPACE)
            if start and start in "\"'":
                path.append(self.string())
            else:
                bare = _BARE.match(self.text, self.at)
                if not bare:
                    raise ValueError("bad key")
                path.append(bare.group())
                self.at = bare.end()
            if self.skip(_INLINE_SPACE) != ".":
                return path
            self.at += 1

    def value(self) -> Any:
        start = self.text[self.at:self.at + 1]
        if start and start in "\"'":
            return self.string()
        if start == "[":
            return self.array()
        if start == "{":
            return self.inline_table()
        scalar = _SCALAR.match(self.text, self.at)
        if not scalar:
            raise ValueError("missing value")
        self.at = scalar.end()
        return {"true": True, "false": False}.get(scalar.group(), scalar.group())

    def string(self) -> str:
        quote = self.text[self.at]
        triple = quote * 3
        if self.text.startswith(triple, self.at):
            pattern = r'"""((?:[^"\\]|\\[\s\S]|"(?!""))*"{0,2})"""' if quote == '"' else r"'''((?:[^']|'(?!''))*'{0,2})'''"
        else:
            pattern = r'"((?:[^"\\\n]|\\.)*)"' if quote == '"' else r"'([^'\n]*)'"
        found = re.compile(pattern).match(self.text, self.at)
        if not found:
            raise ValueError("unfinished string")
        self.at = found.end()
        body = found.group(1)
        if pattern.startswith(triple) and body.startswith("\n"):
            body = body[1:]             # TOML drops a line break right after the opening quotes
        if quote == '"' and "\\" in body:
            body = re.sub(r"\\(?:u([0-9a-fA-F]{4})|\n\s*|(.))",
                          lambda e: chr(int(e.group(1), 16)) if e.group(1) else _ESCAPES.get(e.group(2) or "", ""), body)
        return body

    def array(self) -> List[Any]:
        self.at += 1
        items = []
        while self.skip() != "]":
            items.append(self.value())
            if self.skip() == ",":
                self.at += 1
            elif self.text[self.at:self.at + 1] != "]":
                raise ValueError("bad list")
        self.at += 1
        return items

    def inline_table(self) -> Dict[str, Any]:
        self.at += 1
        table: Dict[str, Any] = {}
        while self.skip() != "}":
            self.pair(table)
            if self.skip() == ",":
                self.at += 1
            elif self.text[self.at:self.at + 1] != "}":
                raise ValueError("bad table")
        self.at += 1
        return table


def parse_toml(text: str) -> Dict[str, Any]:
    try:
        import tomllib
    except ImportError:             # Python 3.9 and 3.10
        parse: Callable[[str], Dict[str, Any]] = lambda t: _MiniToml(t).parse()
    else:
        parse = tomllib.loads
    try:
        return parse(text.lstrip("\ufeff"))
    except RecursionError:
        raise ValueError("nested too deeply") from None


# -- findings ------------------------------------------------------------------------
_REGISTRY_ONLY = "Prefer a version from the official package registry, or ask the author why it is needed."


def _source_finding(dep: Dep, locked: bool) -> m.Finding:
    source, topic = dep.source, "dependency-source"
    if source.kind == "insecure":
        return m.Finding(
            "GS-DEPS-001", "A dependency is downloaded in an unsafe way", "high", "high", "integrity",
            "A package comes from an unencrypted address, a bare number address, or a shortened link.",
            "The code can be swapped on the way to you, or by whoever controls the address, and "
            "nobody would notice.", "Do not install this until the package comes from a trusted source.",
            "", topic, snippet=source.text)
    if source.kind == "alias":
        return m.Finding(
            "GS-DEPS-009", "A dependency is installed under another name", "low", "high", "integrity",
            "A package name in this project really installs a different package.",
            "This is a supported feature, but it can hide what is being installed.",
            "Check that the real package is one you would expect.", "", topic, snippet=source.text)
    if source.kind == "replace":
        return m.Finding(
            "GS-DEPS-010", "A Go module is swapped for another one", "low", "high", "integrity",
            "The project replaces a module with code from a different place.",
            "This is common for forks and fixes, but the replacement may not be widely reviewed.",
            "Check who owns the replacement.", "", topic, snippet=source.text)
    if source.kind == "url":
        return m.Finding(
            "GS-DEPS-004", "A dependency is downloaded from a website", "low" if dep.dev or locked else "medium",
            "high", "integrity",
            "A package is downloaded from a web address instead of the official package registry.",
            "The registry keeps published versions unchanged and removes known malware. A website "
            "can replace the file at any time.", _REGISTRY_ONLY, "", topic, snippet=source.text)
    if source.pin:
        return m.Finding(
            "GS-DEPS-003", "A dependency comes straight from a code repository", "low", "high", "integrity",
            "A package comes from a fixed %s in a code repository instead of the official package registry."
            % ("point" if source.pin == "commit" else "version label"),
            "This is common for fixes that are not released yet. The code skips the registry's checks.",
            "Check who owns that repository.",
            "" if source.pin == "commit" else "A version label can be moved to different code later.",
            topic, snippet=source.text)
    held = dep.dev or locked
    return m.Finding(
        "GS-DEPS-002", "A dependency follows the newest code in a repository", "low" if held else "medium",
        "high", "integrity",
        "A package comes from a code repository without a fixed version.",
        "Whatever the repository contains at that moment is installed, including changes nobody has "
        "reviewed." + (" A lock file in this project fixes the version for now." if locked else ""),
        "Ask the author to fix the dependency to one version, or check who owns the repository.",
        "", topic, snippet=source.text)


def _redirect(url: str, main: bool) -> Optional[m.Finding]:
    """A setting that changes where packages are downloaded from."""
    host = _host(url)
    kind = host_kind(host)
    insecure = url.startswith("http://") and kind in ("public", "ip")
    if kind == "local" or (host in _REGISTRIES and not insecure):
        return None
    serious = insecure and host not in _REGISTRIES
    mild = host in _REGISTRIES or _HOSTED.search(host) or not main
    return m.Finding(
        "GS-DEPS-006", "Packages are downloaded from an unusual registry",
        "high" if serious else "low" if mild else "medium", "high", "integrity",
        "A settings file %s from a server other than the official registry%s."
        % ("downloads packages" if main else "downloads some packages",
           ", over an unencrypted connection" if insecure else ""),
        "That server decides which code is installed, even for well-known package names.",
        "Remove the setting, or install only if you know who runs the server.",
        "Companies often use their own package server." if not serious else "", "dependency-source",
        snippet=url)


def _no_tls(snippet: str) -> m.Finding:
    return m.Finding(
        "GS-DEPS-007", "Download security checks are turned off", "medium", "high", "integrity",
        "A settings file tells the installer to accept a server without checking its identity.",
        "Someone on the network could replace a package with a harmful one.",
        "Remove this setting before you install anything.", "", "security-bypass", snippet=snippet)


def _extra_index(url: str) -> m.Finding:
    return m.Finding(
        "GS-DEPS-008", "Packages may come from a second registry", "low", "high", "integrity",
        "The installer also looks for packages on a second server.",
        "If both servers offer the same package name, you may get the one you did not expect.",
        "Check who runs the second server.", "", "dependency-source", snippet=url)


def _clean_url(value: str) -> str:
    return value.strip().strip("\"'")


def npmrc(text: str) -> Iterator[Tuple[int, m.Finding]]:
    for number, line in enumerate(text.splitlines(), 1):
        key, eq, value = line.strip().partition("=")
        key, value = key.strip(), _clean_url(value)
        if not eq or key.startswith(("#", ";")):
            continue
        if key == "registry" or key.endswith(":registry"):
            finding = _redirect(value, main=key == "registry")
            if finding:
                yield number, finding
        elif key == "strict-ssl" and value.lower() == "false":
            yield number, _no_tls("strict-ssl=false")
        elif re.search(r"(?i)_(?:authToken|auth|password)$", key):
            confidence = literal_secret("token", value)
            if confidence:
                yield number, m.Finding(
                    "GS-DEPS-011", "A registry password is stored in the project", "medium", confidence,
                    "privacy", "A package registry login is written in a settings file.",
                    "Everyone who gets these files can use that login.",
                    "Do not use it. If it is yours, cancel it and create a new one.",
                    "It may be expired. GhostScan did not try it.", "inline-secret",
                    snippet="registry login (value not shown)")


def yarnrc(text: str) -> Iterator[Tuple[int, m.Finding]]:
    for number, line in enumerate(text.splitlines(), 1):
        found = re.match(r"\s*(npmRegistryServer|registry|enableStrictSsl|strict-ssl)\s*:?\s+(\S+)", line)
        if not found:
            continue
        key, value = found.group(1), _clean_url(found.group(2))
        if key in ("npmRegistryServer", "registry"):
            finding = _redirect(value, main=not line.startswith((" ", "\t")))
            if finding:
                yield number, finding
        elif value.lower() == "false":
            yield number, _no_tls("%s: false" % key)


_PIP_OPTION = re.compile(
    r"^\s*(?:--)?(index-url|extra-index-url|trusted-host|find-links|-i|-f)[\s=:]+(.+?)\s*$", re.I)


def pip_options(text: str) -> Iterator[Tuple[int, m.Finding]]:
    """Index options, written the same way in requirements files and pip.conf."""
    for number, line in enumerate(text.splitlines(), 1):
        found = _PIP_OPTION.match(re.sub(r"\s#.*$", "", line[:2000]))
        if not found:
            continue
        key = found.group(1).lower()
        for value in map(_clean_url, found.group(2).split()):
            if key == "trusted-host":
                if host_kind(value.rsplit(":", 1)[0] if value.count(":") == 1 else value) != "local":
                    yield number, _no_tls("trusted-host %s" % value)
            elif "://" not in value:
                continue
            elif key in ("extra-index-url", "find-links", "-f") and not _unsafe(value):
                if _host(value) not in _REGISTRIES and host_kind(_host(value)) != "local":
                    yield number, _extra_index(value)
            else:
                finding = _redirect(value, main=True)
                if finding:
                    yield number, finding


def python_indexes(text: str) -> Iterator[Tuple[int, m.Finding]]:
    """Package indexes declared in pyproject.toml and Pipfile."""
    data = parse_toml(text)
    tool = as_dict(data.get("tool"))
    declared = [as_dict(tool.get("uv")).get("index"), as_dict(tool.get("poetry")).get("source"),
                as_dict(tool.get("pdm")).get("source"), data.get("source")]
    for item in (as_dict(i) for group in declared if isinstance(group, list) for i in group):
        url = item.get("url")
        if not isinstance(url, str):
            continue
        host, line = _host(url), line_of(text, url)
        if item.get("verify_ssl") is False and host_kind(host) != "local":
            yield line, _no_tls("verify_ssl = false")
        if _unsafe(url):
            finding = _redirect(url, main=True)
            if finding:
                yield line, finding
        elif host not in _REGISTRIES and host_kind(host) != "local":
            yield line, _extra_index(url)


def gem_sources(text: str) -> Iterator[Tuple[int, m.Finding]]:
    for number, line in enumerate(text.splitlines(), 1):
        found = re.match(r"source\s*\(?\s*['\"]([^'\"]{1,300})['\"]", line)
        finding = _redirect(found.group(1), main=True) if found and "://" in found.group(1) else None
        if finding:
            yield number, finding


_LOCKED_URL = {
    "package-lock.json": re.compile(r'"resolved":\s{0,4}"([^"\n]{1,600})"'),
    "npm-shrinkwrap.json": re.compile(r'"resolved":\s{0,4}"([^"\n]{1,600})"'),
    "yarn.lock": re.compile(r'(?m)^\s{1,8}resolved\s+"?([^"\s]{1,600})'),
    "pnpm-lock.yaml": re.compile(r"\btarball:\s{0,4}['\"]?(https?://[^\s'\",}]{1,600})"),
}


def lockfile(name: str, text: str) -> Iterator[Tuple[int, m.Finding]]:
    """One finding per unexpected download host, not one per package."""
    seen: Dict[str, List[Any]] = {}
    for hit in _LOCKED_URL[name].finditer(text):
        url = hit.group(1)
        if not re.match(r"https?://", url):
            continue                            # git and local entries: judged in the manifest
        host = _host(url)
        if host in _REGISTRIES or host in _GIT_HOSTS or host_kind(host) == "local":
            continue
        seen.setdefault(host, [0, hit.start(), url])[0] += 1
    for host, (count, at, url) in list(seen.items())[:20]:
        severity = "high" if _unsafe(url) else "low" if _HOSTED.search(host) else "medium"
        yield text.count("\n", 0, at) + 1, m.Finding(
            "GS-DEPS-005", "The lock file downloads packages from an unusual server", severity, "high",
            "integrity",
            "The lock file, which decides what is really installed, takes %d package%s from a server "
            "that is not a known package registry." % (count, "" if count == 1 else "s"),
            "Lock files are rarely read by people, so this is a good place to slip in a changed package.",
            "Ask the author why, or install only if you know who runs that server.",
            "Companies often use their own package server." if severity != "high" else "",
            "dependency-source", snippet=url)


# -- the engine --------------------------------------------------------------------------
Settings = Callable[[str], Iterator[Tuple[int, m.Finding]]]
_MANIFESTS: Dict[str, Callable[[str], Iterator[Dep]]] = {
    "package.json": package_json, "pyproject.toml": pyproject, "Pipfile": pipfile,
    "Cargo.toml": cargo, "go.mod": go_mod, "Gemfile": gemfile,
}
_SETTINGS: Dict[str, Settings] = {
    ".npmrc": npmrc, ".yarnrc": yarnrc, ".yarnrc.yml": yarnrc, "pip.conf": pip_options, "pip.ini": pip_options,
    "pyproject.toml": python_indexes, "Pipfile": python_indexes, "Gemfile": gem_sources,
}
_LOCKS = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"),
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock"), "Pipfile": ("Pipfile.lock",),
    "Cargo.toml": ("Cargo.lock",), "Gemfile": ("Gemfile.lock",),
}
_REQUIREMENTS = re.compile(r"^(?:[\w.-]*requirements[\w.-]*|constraints)\.(?:txt|in)$|(?:^|/)requirements/[\w.-]+\.(?:txt|in)$", re.I)
_DEV_FILE = re.compile(r"dev|test|lint|doc|ci\b|bench|example", re.I)


def _is_requirements(entry: Entry) -> bool:
    return bool(_REQUIREMENTS.search(entry.name) or _REQUIREMENTS.search(entry.rel))


def _wanted(entry: Entry) -> bool:
    return entry.name in _MANIFESTS or entry.name in _SETTINGS or entry.name in _LOCKED_URL \
        or _is_requirements(entry)


def _locked(tree: Tree, entry: Entry) -> bool:
    """A lock file next to the manifest or in a folder above it (monorepos)."""
    folder = posixpath.dirname(entry.rel)
    while True:
        if any(tree.get(posixpath.join(folder, name)) for name in _LOCKS.get(entry.name, ())):
            return True
        if not folder:
            return False
        folder = posixpath.dirname(folder)


class DependencyCheck(Engine):
    id = "ghost.deps"
    name = "Dependency sources"
    capability = "Where dependencies are downloaded from"
    limitations = (
        "Only the download location of a dependency was checked, not its code.",
        "Python, Rust and Ruby lock files, and Java and PHP manifests, are not read by this check.",
    )

    def applicable(self, ctx: Context) -> bool:
        return any(_wanted(f) for f in ctx.tree.files)

    def run(self, ctx: Context, result: m.EngineResult) -> None:
        entries = [f for f in ctx.tree.files if not f.binary and _wanted(f)]
        result.files_applicable = len(entries)
        declared = usual = 0
        for entry in entries:
            if ctx.expired():
                result.status = m.INCONCLUSIVE
                break
            result.files_examined += 1
            try:
                deps = self._file(ctx.tree, entry, result)
            except ValueError:
                unparsed(result, entry)
                continue
            deps = [d for d in deps if not d.local]
            declared += len(deps)
            ctx.packages.update(d.name for d in deps)
            usual += sum(1 for d in deps if d.source is None or d.source.kind == "alias")
        if declared:
            result.note = "%d declared package%s, %d from public registries" % (
                declared, "" if declared == 1 else "s", usual)
        else:
            result.note = "No packages are declared"

    def _file(self, tree: Tree, entry: Entry, result: m.EngineResult) -> List[Dep]:
        text = tree.text(entry)
        side = in_side_dir(entry.rel)
        deps: List[Dep] = []
        settings = _SETTINGS.get(entry.name)
        if _is_requirements(entry):
            deps = list(requirements(text, bool(_DEV_FILE.search(entry.rel))))
            settings = pip_options
        elif entry.name in _MANIFESTS:
            deps = list(_MANIFESTS[entry.name](text))
        elif entry.name in _LOCKED_URL:
            def settings(content: str) -> Iterator[Tuple[int, m.Finding]]:
                return lockfile(entry.name, content)
        unusual = [d for d in deps if d.source]
        locked = bool(unusual) and _locked(tree, entry)
        for dep in unusual[:500]:
            finding = _source_finding(dep, locked)
            where = dep.source.text.rsplit(": ", 1)[-1]
            finding.line = line_of(text, json.dumps(dep.name), where) if entry.name == "package.json" \
                else line_of(text, where)
            add(result, entry, finding, side)
        for line, finding in settings(text) if settings else ():
            finding.line = line
            add(result, entry, finding, side)
        if entry.rel == "package.json" and len(deps) > 0 and not _locked(tree, entry):
            self._missing_lock(text, entry, result)
        return deps

    def _missing_lock(self, text: str, entry: Entry, result: m.EngineResult) -> None:
        data = as_dict(parse_json(text))
        # Libraries leave the lock file out on purpose, so only apps are mentioned.
        if data.get("private") is not True and "start" not in as_dict(data.get("scripts")):
            return
        if any(data.get(key) for key in ("bin", "exports", "files", "workspaces")):
            return
        add(result, entry, m.Finding(
            "GS-DEPS-012", "No lock file", "info", "high", "missing",
            "This app lists its dependencies but does not record the exact versions the author used.",
            "You may get newer versions than the author tested.",
            "No action is needed. A lock file makes installs repeatable.", "", "", line=1))
