#!/usr/bin/env python3
"""Single entry point for hooks, skills and the terminal."""
import os
import sys

# Most shell commands install nothing. If none of these appear anywhere in the hook input,
# answer before importing anything. A match only means guard.py takes a proper look.
HINTS = ("clone", "install", "npm", "npx", "pnpx", "pipx", "yarn", "bun", "uv", "dlx", "add", "sync", "setup",
         "bootstrap", "configure", "curl", "wget", "iwr", "irm", "invoke-", "iex", "download", "aria2c",
         "poetry", "pipenv", "composer", "conda", "mamba", "deno", "go get", "go run", "gem ", "checkout",
         "pip wheel", "requirement", "make deps", "plugin-dir", "marketplace", "-enc", "base64",
         "unzip", "untar", "tar x", "tar -", "tar z", "expand-archive", "7z", "wheel", "tap ", "deps", "nix ",
         "cookiecutter", "copier", "gh api", "gist", "urlopen", "requests.get", ".deb", ".rpm", ".pkg", ".msi",
         "skills", "/commands", "/agents", "/plugins", "/hooks", "/rules", "output-styles",
         ".agents", ".codex", ".cursor", ".gemini", ".copilot", ".opencode", ".windsurf",
         "UserPromptExpansion") + tuple(
    # The whole folder as a word of its own; the hook input always names a path below it.
    ".claude" + end for end in (" ", '"', ";", "&", "|", ")", "*", "\\n", "/ ", '/"', "/;", "/&", "/|", "/)", "/*", "/."))


def ordinary(raw):
    # Quotes and backslashes can split a word without changing what the shell sees.
    low = raw.lower().replace("'", "").replace('\\"', "").replace("\\\\", "")
    return raw.lstrip().startswith("{") and "\\u" not in raw \
        and not any(hint.lower() in low for hint in HINTS)


def start():
    if sys.version_info < (3, 9):
        # Hooks must never break a session, so say why and step aside.
        sys.stderr.write("GhostScan needs Python 3.9 or newer; this is %s.\n" % sys.version.split()[0])
        return 1
    raw = None
    if sys.argv[1:2] == ["hook"]:
        raw = sys.stdin.buffer.read().decode("utf-8", "replace")
        if ordinary(raw):
            return 0
    # Run with -I, so the inspected folder can never shadow a module.
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), ".."))
    if raw is not None:
        from ghostscan.guard import main
        return main(raw)
    if sys.argv[1:2] == ["hook-worker"]:         # started by `hook`, which can stop it
        from ghostscan.guard import worker
        return worker(sys.stdin.buffer.read().decode("utf-8", "replace"))
    from ghostscan.cli import main
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(start())
