#!/usr/bin/env python3
"""Show what GhostScan says about small, harmless folders made for the purpose.

Nothing in them is ever run, and every address uses a reserved name that cannot resolve.
Usage: python3 examples/demo.py [super-seo-skill|honest|unusual|risky|empty]
"""
import os
import subprocess
import sys
import tempfile

PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugin")
sys.path.insert(0, PLUGIN)

from ghostscan.demo import FOLDERS, write  # noqa: E402


def main():
    with tempfile.TemporaryDirectory() as work:
        for name in sys.argv[1:] or list(FOLDERS):
            folder = write(name, work)
            sys.stdout.flush()
            subprocess.run([sys.executable, "-I", os.path.join(PLUGIN, "scripts", "ghostscan.py"), "scan", folder,
                            "--builtin-only", "--fresh", "--data-dir", os.path.join(work, "data")], check=True)
            print()


if __name__ == "__main__":
    main()
