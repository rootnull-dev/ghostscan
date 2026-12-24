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
COLLECTIONS = (5, 100)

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
        with tempfile.TemporaryDirectory() as tree:
            build(tree, 1000)
            help_ = statistics.median(run(["help"], env=env)[0] for _ in range(9))
            a = json.loads(run(["scan", tree, "--builtin-only", "--json", "--fresh"], env=env)[1])
            sizes = [len(run(["report"] + words, env=env)[1]) for words in ([], ["detailed"], ["technical"])]
            saved = os.path.getsize(os.path.join(home, "reports", max(
                os.listdir(os.path.join(home, "reports")), key=lambda n: os.path.getmtime(os.path.join(home, "reports", n)))))
            print("\nStarting GhostScan and printing help: %.0f ms" % help_)
            print("Report for 1000 clean files: %d characters, detailed %d, technical %d, saved file %.1f KB" % (
                sizes[0], sizes[1], sizes[2], saved / 1000))
            engines = [e for e in a["engines"] if e["external"] and e["status"] != "NOT APPLICABLE"]
            print("Optional engines on this computer: %s" % (", ".join(e["name"] for e in engines if e["version"]) or "none, so their time was not measured"))
        print("\n| Collection | First review | Again, from saved results | Text sent to Claude |")
        print("| ---: | ---: | ---: | ---: |")
        for count in COLLECTIONS:
            with tempfile.TemporaryDirectory() as tree:
                for n in range(count):
                    os.makedirs(os.path.join(tree, "skill-%d" % n))
                    with open(os.path.join(tree, "skill-%d" % n, "SKILL.md"), "w") as out:
                        out.write("---\nname: skill-%d\ndescription: Sums numbers.\n---\nAdd the numbers.\n" % n)
                    with open(os.path.join(tree, "skill-%d" % n, "run.py"), "w") as out:
                        out.write(PY.format(n=n))
                first, again = (run(["collection", tree], env=env)[0] / 1000 for _ in range(2))
                context = run(["collection", tree, "--for-claude"], env=env)[1].strip()
                print("| %d skills | %.2f s | %.2f s | %d characters |" % (count, first, again, len(context)))
        full = statistics.median(run(["hook"], quiet, env)[0] for _ in range(15))
        print("\nOne hook call with %d saved reviews: %.0f ms" % (len(os.listdir(os.path.join(home, "reports"))), full))
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print("\nPeak memory of the largest run: %.0f MB" % (
        peak / (1 << 20) if platform.system() == "Darwin" else peak / 1024))


if __name__ == "__main__":
    main()
