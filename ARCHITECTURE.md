# Architecture

GhostScan is a Claude Code plugin around a small, independent Python engine. The engine
needs Python 3.9+ and nothing else, and it never imports anything from Claude Code.

```
plugin/                     what users install
  .claude-plugin/plugin.json
  hooks/hooks.json          GhostGuard: when to review, and what to ask the user
  skills/                   typed commands and natural-language requests
  scripts/ghostscan.py      the single entry point for hooks, skills and the terminal
  ghostscan/
    shell.py                reads a shell command and says what it would bring in
    guard.py                GhostGuard: decisions, hook protocol, watchdog process
    walk.py                 read-only inventory, content hash, artifact types
    engine.py               common scanner interface and runner
    checks/                 built-in engines (standard library only)
    adapters/               optional third-party scanners the user already installed
    policy.py               merging and verdicts, fully deterministic
    sanitize.py             redaction, escape-sequence and prompt-injection hygiene
    cache.py                assessment cache and history
    report/                 GhostReport: banner, colors, three report levels, JSON
```

Data flows one way: `Tree -> Engine.run -> Finding -> policy.conclude -> Assessment -> report`.

## Rules every module follows

1. Standard library only, Python 3.9 syntax. No network code in the engine or built-in checks.
2. Inspected content is read as bytes and never imported, unpickled, executed or passed to a
   shell. Git metadata is parsed as text because running `git` can execute repository config.
3. Checks read files through `Tree.data` / `Tree.text`, which cap the size.
4. A `Finding` describes a concern in GhostScan's own words. File content goes only in
   `snippet`, `path` and `refs`; the runner sanitizes them, and only `path` (reduced by
   `sanitize.label`) may reach the model.
5. A missing, skipped or failed engine is reported as such, never as a pass.
6. A finding answers six questions: observed, why, evidence, confidence, action, uncertainty.

## Severity

| Severity | Meaning |
| --- | --- |
| critical | Evidence of malicious intent, or a known-malicious package |
| high | Dangerous behavior that runs on install, on load, or without the user noticing |
| medium | Unusual enough that a person should look before proceeding |
| low | Worth knowing; common in legitimate software |
| info | Context |

Confidence is separate: `high` means the evidence is structural (a parsed field), `medium` a
specific pattern in code that runs, `low` a pattern that is often harmless. A serious finding
with low confidence yields CAUTION, not HIGH RISK. Text in docs, tests and samples
(`Entry.low_weight`) is reported at low severity at most, unless something that runs at
install time refers to it.

## Topics

`Finding.topic` lets engines that notice the same concern merge into one finding:
`install-script`, `download-exec`, `obfuscation`, `credential-access`, `exfiltration`,
`persistence`, `security-bypass`, `reverse-shell`, `miner`, `hidden-text`, `prompt-injection`,
`agent-permissions`, `agent-hook`, `mcp-unpinned`, `mcp-insecure-url`, `inline-secret`,
`dependency-source`, `unsafe-deserialization`, `checksum-mismatch`, `symlink-escape`,
`git-config-exec`, `binary-file`, `known-malware`, and `advisory:<package>:<id>`.
