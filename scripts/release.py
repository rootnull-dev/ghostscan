#!/usr/bin/env python3
"""Checks and packs a release. It never uploads, tags or signs anything.

    python3 scripts/release.py check [--tag v0.3.0]    is everything consistent?
    python3 scripts/release.py build DIR               the zip, SHA256SUMS and release notes

The same files always give the same zip, byte for byte, so anyone can rebuild it and compare.
"""
import argparse
import ast
import hashlib
import json
import os
import re
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "plugin")
EXTRA = ("THIRD_PARTY_NOTICES.md", "SECURITY.md", "CHANGELOG.md")
ALLOWED = (".py", ".md", ".json")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def version():
    return re.search(r'__version__ = "([^"]+)"', read("plugin", "ghostscan", "__init__.py")).group(1)


def contents():
    """(name in the zip, path on disk), sorted; caches are left out."""
    out = []
    for folder, dirs, names in os.walk(PLUGIN):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in names:
            path = os.path.join(folder, name)
            if not name.endswith(".pyc") and name != ".DS_Store":
                out.append(("ghostscan/" + os.path.relpath(path, PLUGIN).replace(os.sep, "/"), path))
    out += [("ghostscan/" + name, os.path.join(ROOT, name)) for name in EXTRA]
    return sorted(out)


def notes():
    """The changelog section of this version."""
    text = read("CHANGELOG.md")
    found = re.search(r"(?ms)^## %s\b[^\n]*\n(.*?)(?=^## |\Z)" % re.escape(version()), text)
    return found.group(1).strip() if found else ""


def problems(tag=""):
    now, out = version(), []
    manifest = json.loads(read("plugin", ".claude-plugin", "plugin.json"))
    if manifest["version"] != now:
        out.append("plugin.json says %s, the code says %s" % (manifest["version"], now))
    listed = re.search(r"(?m)^## (\S+)([^\n]*)", read("CHANGELOG.md"))
    if not listed or listed.group(1) != now:
        out.append("the newest changelog entry is not %s" % now)
    if tag and tag != "v" + now:
        out.append("the tag is %s, the version is %s" % (tag, now))
    if tag and listed and "unreleased" in listed.group(2).lower():
        out.append("the changelog still says unreleased")
    if tag and not notes():
        out.append("there are no release notes in the changelog")
    if read("LICENSE") != read("plugin", "LICENSE"):
        out.append("the two LICENSE files differ")
    notices = read("THIRD_PARTY_NOTICES.md")
    for name in ("OSV-Scanner", "GuardDog", "Skill Scanner", "ModelScan"):
        if name not in notices:
            out.append("%s is missing from THIRD_PARTY_NOTICES.md" % name)
    for name, path in contents():
        if os.path.islink(path):
            out.append("%s is a link" % name)
        elif not name.endswith(ALLOWED) and name != "ghostscan/LICENSE":
            out.append("%s is not a kind of file that belongs in the plugin" % name)
        elif name.endswith(".py"):
            out += ["%s imports %s, which is not in the standard library" % (name, module)
                    for module in foreign(path)]
    for workflow in os.listdir(os.path.join(ROOT, ".github", "workflows")):
        for used in re.findall(r"uses:\s*(\S+)", read(".github", "workflows", workflow)):
            if not used.startswith("./") and not re.search(r"@[0-9a-f]{40}$", used):
                out.append("%s: %s is not pinned to a commit" % (workflow, used))
    return out


def foreign(path):
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names.add(node.module.split(".")[0])
    known = getattr(sys, "stdlib_module_names", None)          # Python 3.10 and newer
    # tomllib came with 3.11; the plugin works without it.
    return sorted(names - set(known) - {"ghostscan", "tomllib"}) if known else []


def build(folder):
    os.makedirs(folder, exist_ok=True)
    name = "ghostscan-%s.zip" % version()
    path = os.path.join(folder, name)
    # Stored, not compressed: compressed bytes depend on the zlib version of the machine.
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as out:
        for inside, source in contents():
            entry = zipfile.ZipInfo(inside, (1980, 1, 1, 0, 0, 0))
            entry.create_system, entry.external_attr = 3, 0o100644 << 16
            with open(source, "rb") as handle:
                out.writestr(entry, handle.read())
    with open(path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    for file, text in (("SHA256SUMS", "%s  %s\n" % (digest, name)), ("NOTES.md", notes() + "\n")):
        with open(os.path.join(folder, file), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return digest, path


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check").add_argument("--tag", default="")
    commands.add_parser("build").add_argument("folder")
    args = parser.parse_args()
    if args.command == "check":
        found = problems(args.tag)
        print("\n".join(found) if found else "GhostScan %s is consistent." % version())
        return 1 if found else 0
    digest, path = build(args.folder)
    print("%s  %s" % (digest, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
