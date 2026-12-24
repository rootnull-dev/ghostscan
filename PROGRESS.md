# Progress

Milestone: 0.3.0, a clearer report and reviews of many projects. Built and tested on Linux on 2026-12-24, on the local
branch `improve/trust-experience`. Not pushed, released or tagged. 0.2.0 was never released either.

## 0.3.0 in short
- New: `archive.py`, `collection.py`, `decisions.py`, `export.py`, `scripts/icons.py`, and the commands collection,
  installed, decisions and export. Report pages rewritten in place; the engine and the verdict rules are unchanged.
- `POLICY_VERSION` stays 4. `SCHEMA_VERSION` is 1.2: `EngineResult.cause`, `Capability.kind`, `Artifact.version` and
  `Assessment.inventory` were added, with defaults, so older reports still open.
- Accepted findings never reach `policy.py` or a GhostGuard decision. Collections use the built-in checks by default.
- SkillSpector was compared from its documentation, not installed or run. An adapter is on the roadmap.
- SARIF output was validated against the official 2.1.0 schema. That check is not part of the test suite.
- Tested: Linux with Python 3.9 and 3.13, and typed commands in Claude Code. Not tested: macOS, Windows, an automatic
  review in live Claude Code, and the optional scanners with this version.

## 0.2.0 in short
- Permissions (`capabilities.py`), coverage (`coverage.py`), comparison (`compare.py`), doctor, demo, and the action that was
  taken (`Assessment.taken`, set by `guard.py`). Pages in `report/trust.py`.
- `POLICY_VERSION` is 4: a link to private folders is also recognized with Windows paths, curly apostrophes no longer
  hide an instruction, and hidden comments that say "don't tell the user" or ask for private files are found. `SCHEMA_VERSION` is 1.1; reports from 0.1.0 still open.
- Doctor says READY only after Claude Code really ran the automatic review with this version.
- Cost: 50 more characters for Claude when known vulnerabilities were not looked up, about 55 more estimated tokens per
  session for the three new commands, 1,000 files 0.24 to 0.28 s, 10,000 files 0.71 to 1.04 s.
- CI, release script and draft-only release workflow exist. The release workflow has never run.

## Decisions
- Standard library only, Python 3.9+: nothing to install beside the plugin. Rich, Typer, Pydantic,
  SQLite and pyfiglet were not needed.
- The plugin is in `plugin/`, so docs and tests do not ship, and `CLAUDE.md` is not at a plugin root.
- Typed commands are answered by a hook, without the model. Claude gets a compact form only for
  automatic reviews and natural-language requests.
- GhostGuard only asks or denies, never allows.
- `response` defaults to `ask`. An approved CAUTION is not asked again in that session unless the
  findings change. HIGH RISK always asks.
- Default mode also asks when a review is INCONCLUSIVE or the target cannot be worked out. An empty
  folder does not ask.
- Download plus install or run in one command is denied in `ask` and `strict`, with the advice to
  split it. `git pull && npm install` counts too.
- Reviews started by a hook run in a child process that is killed after 60 s (typed: 140 s), because
  a slow regular expression cannot be interrupted from inside Python.
- Registry packages (`npm install x`) are reported as not reviewed instead of asking every time.
- Advisory lookups are off by default because they send package names to osv.dev.
- MCP Scanner is left out: its config modes start the servers being checked.
- License: Apache-2.0, matching the integrated scanners.
- ruflo was used for the swarm layout and role definitions only (its CLI ran in a throwaway folder).
  `ruflo init` was not run: it installs hooks, an MCP server and a daemon.

- `git switch other && npm install` is sent back to be split as well: the other branch was not what
  got reviewed. New local branches and restored files are not affected.
- Putting something into an assistant's folder counts as installing it. The source is reviewed as if it
  already sat there (`Tree.place`), because that decides which files are read as instructions. Only
  what is copied is reviewed, not the project around it.
- Unpacking into one skill's own folder is reviewed afterwards, like a clone. Unpacking into the whole
  `skills` folder asks first, since the new files could not be told apart.
- Clones in the background are denied in `ask` and `strict`, because a half-finished clone looks clean.

- **Name:** the owner chose to keep GhostScan (2026-12-23), knowing that `ghostscan` is taken on PyPI
  by an imaging library and that cantrepro/ghostscan on GitHub is another security tool. The plugin
  installs through Claude Code, not PyPI, so nothing has to be renamed.

## Done and tested (2026-12-23, macOS arm64)
- 383 tests in ten files on Python 3.9, 3.10, 3.11, 3.12 and 3.13.
- 0.2.0 in live Claude Code: automatic review before a command and after a clone, and the typed commands
  doctor, demo and diff.
- Live Claude Code 2.1.346: typed commands cost 0 turns; a combined clone and install was stopped,
  split, and the clone reported HIGH RISK; `curl | sh` was stopped; a commit message that mentions
  installs was left alone.
- Install, update and uninstall in a separate configuration folder. Uninstalling deleted saved reports.
- `claude plugin validate`, also with `--strict` and `--profile directory`.
- Adapters against the real OSV-Scanner, GuardDog, Skill Scanner and ModelScan.
- Two independent security reviews by subagents. Findings were fixed and turned into tests, except the
  limits listed in THREAT_MODEL.md. The second round of fixes was checked with the reviewer's own
  probes, not by a third reviewer.
- False alarms: 341 everyday commands and about 25 honest folders. Of 89 installed skills reviewed as if
  they were being copied in, 87 were LOW, one CAUTION (it does read browser cookies) and one INCONCLUSIVE
  (it ships `node_modules`).
- 1.47 million random commands, many with copies into skill folders: no crash, slowest 124 ms with three runs at once.
- Benchmark: see README.

## Not tested
- Linux, Intel Macs, Windows and a real PowerShell. CI will cover the first two and try Windows after the first push.
- Zip bombs (archives are never opened), and two hooks of one session writing their notes at the same
  moment. The likely cost there is one repeated question.

## Next
- Read the first CI results, above all Windows, and correct the README if a system fails.
- A square icon for the plugin directory (optional; the logo itself stays as it is).

## Needs the owner
- Publishing, pushing and the Anthropic directory submission.
