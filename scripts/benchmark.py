#!/usr/bin/env python3
"""Measure GhostScan on synthetic trees. Prints a Markdown table of real timings.

Every number is measured in a fresh process, so startup and memory are included.
"""
import json
import os
import platform
import random
import resource
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
ENTRY = os.path.join(ROOT, "plugin", "scripts", "ghostscan.py")
SIZES = (10, 100, 1000, 10000)

PY = '''"""Module {n}."""
import os
import json


def load_{n}(path):
    """Read a small config file."""
    with open(os.path.join(path, "config.json")) as handle:
        return json.load(handle)


def total_{n}(items):
    return sum(item["value"] * {n} for item in items if item)
'''
JS = '''"use strict";
const path = require("path");
function resolve{n}(dir) {{ return path.join(dir, "item-{n}"); }}
module.exports = {{ resolve{n} }};
'''


def build(root, count):
    rng = random.Random(1)
    with open(os.path.join(root, "package.json"), "w") as out:
        json.dump({"name": "synthetic", "version": "1.0.0", "scripts": {"test": "node test.js"},
                   "dependencies": {"left-pad": "1.3.0"}}, out)
    for n in range(count - 1):
        folder = os.path.join(root, "pkg%d" % (n // 200))
        os.makedirs(folder, exist_ok=True)
        name, body = rng.choice((("m%d.py", PY), ("m%d.js", JS), ("m%d.md", "# Note {n}\n\nText.\n")))
        with open(os.path.join(folder, name % n), "w") as out:
            out.write(body.format(n=n) * rng.randint(1, 4))


def run(args, stdin=None, env=None):
    start = time.perf_counter()
    done = subprocess.run([sys.executable, "-I", ENTRY] + args, input=stdin, text=True,
                          capture_output=True, env=env, check=True)
    return (time.perf_counter() - start) * 1000, done.stdout


def main():
    print("GhostScan benchmark: Python %s, %s %s\n" % (
        platform.python_version(), platform.system(), platform.machine()))
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, CLAUDE_PLUGIN_DATA=home)
        quiet = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": home,
                            "tool_input": {"command": "ls -la"}})
        hook = statistics.median(run(["hook"], quiet, env)[0] for _ in range(15))
        print("Added to an ordinary shell command (one hook call): %.0f ms\n" % hook)
        print("| Files | First scan | Cached scan | Text sent to Claude | Model calls |")
        print("| ---: | ---: | ---: | ---: | ---: |")
        for size in SIZES:
            with tempfile.TemporaryDirectory() as tree:
                build(tree, size)
                base = ["scan", tree, "--builtin-only"]
                first = [run(base + ["--json", "--fresh"], env=env) for _ in range(3)]
                cached = statistics.median(run(base + ["--json"], env=env)[0] for _ in range(3))
                a = json.loads(first[0][1])
                assert a["artifact"]["files"] == size, a["artifact"]["files"]
                context = run(base + ["--for-claude"], env=env)[1].strip()
                print("| %d | %.2f s | %.2f s | %d characters | %d |" % (
                    size, statistics.median(t for t, _ in first) / 1000, cached / 1000,
                    len(context), a["llm_calls"]))
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print("\nPeak memory of the largest run: %.0f MB" % (
        peak / (1 << 20) if platform.system() == "Darwin" else peak / 1024))


if __name__ == "__main__":
    main()
