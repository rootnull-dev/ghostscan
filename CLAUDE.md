# GhostScan development

Read `PROGRESS.md` first, then `ARCHITECTURE.md` if you will touch code. Do not re-research
what `docs/research/scanners.md` and `docs/claude-code.md` already record.

## Rules
- The plugin is everything in `plugin/`. Nothing outside it ships to users.
- Runtime code: standard library only, Python 3.9 syntax. No new dependency without asking.
- Zero LLM calls in the plugin. No network code in `plugin/ghostscan` outside what an
  external scanner does itself, and only when `online_advisories` is on.
- Never execute, import, unpickle or shell out to anything inside an inspected folder,
  including `git`.
- File content reaches the user only through `sanitize.clean`, and the model only as
  `sanitize.label` paths. Snippets never go to the model.
- GhostGuard may return `ask` or `deny`, never `allow`.
- Changed a rule, severity or verdict? Bump `POLICY_VERSION` in `model.py`.
- Every new rule needs a test that fires and a test on honest code that stays quiet.
- Do not edit `assets/ghostscan.svg`. Do not publish or push without the owner's approval.

## Commands
```
uv run --no-project --with pytest --python 3.12 pytest -q
python3 -m compileall -q plugin          # system Python 3.9 must parse it
claude plugin validate ./plugin --strict
claude --plugin-dir ./plugin             # try it live
python3 scripts/benchmark.py             # synthetic trees, 10 to 10,000 files
```
