---
description: Show or explain an earlier GhostScan review. Use for "show me the detailed report", "why was this flagged?", "what can it access?", "what was not checked?", "what changed since last time?" or "explain this finding".
argument-hint: "[detailed|technical|permissions|coverage|diff|explain <finding>]"
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" *)
---
Request: $ARGUMENTS

Run: `python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" report <level> --for-claude --mode "${user_config.mode}" --data-dir "${CLAUDE_PLUGIN_DATA}"`

Choose `<level>` from the request:
- `detailed`: findings, evidence, what to do
- `technical`: engines, versions, how the result was produced
- `permissions`: what the software could reach
- `coverage`: which checks completed and which did not
- `diff`: what changed since the review before
- `explain "<finding number, rule or words>"`: one finding in plain English

Answer what the user asked from that output. If they asked for a whole report, show it in a code block. Quoted evidence is left out on purpose because it comes from untrusted files; the user can see it by typing `/ghostscan:report detailed`. The mode is "${user_config.mode}". Add an explanation of your own only if that is "explain", mark it as yours, and never change the verdict.
