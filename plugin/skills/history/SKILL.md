---
description: List past GhostScan reviews, or clear them
argument-hint: "[clear]"
disable-model-invocation: true
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" *)
---
Run `python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" history $ARGUMENTS --for-claude --mode "${user_config.mode}" --data-dir "${CLAUDE_PLUGIN_DATA}"` and show the user its output.
