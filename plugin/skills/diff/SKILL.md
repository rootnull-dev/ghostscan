---
description: Show what changed since the previous GhostScan review
argument-hint: "[folder]"
disable-model-invocation: true
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" *)
---
Run `python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" diff $ARGUMENTS --for-claude --mode "${user_config.mode}" --data-dir "${CLAUDE_PLUGIN_DATA}"` and show the user its output.
