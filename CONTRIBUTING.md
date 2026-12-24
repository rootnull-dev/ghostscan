# Contributing

You need Python 3.9 or newer, [uv](https://docs.astral.sh/uv/) for the tests, and Claude Code to
try the plugin.

```
uv run --no-project --with pytest --python 3.12 pytest -q
python3 scripts/release.py check
claude plugin validate ./plugin --strict
claude --plugin-dir ./plugin
```

**A new rule** goes in the matching file in `plugin/ghostscan/checks/`. It needs a stable id, plain
words a nontechnical person understands, a test that fires, and a test on honest code that stays
quiet. False alarms teach people to ignore warnings, so when in doubt, lower the severity.

**A new scanner adapter** goes in `plugin/ghostscan/adapters/`. It must be optional, work without an
AI service, never run the inspected code, and be off by default if it sends anything online. Capture
real output as a test fixture.

**A picture.** `python3 scripts/icons.py` draws the icons and verdict labels, and
`python3 scripts/branding_preview.py --readme` redraws the reports in the README from real output. Do not edit those
files by hand, and leave `assets/ghostscan.svg` as it is.

Fixtures must be harmless and synthetic. Use `example.invalid` for addresses. Never commit malware.

No runtime dependencies, no network calls and no AI calls in the plugin. By contributing you agree
that your work is licensed under Apache-2.0.
