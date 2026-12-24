---
description: List the skills you have installed, or review the ones you name
argument-hint: "[name ...|all]"
disable-model-invocation: true
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" *)
---
Run `python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" installed $ARGUMENTS --for-claude --mode "${user_config.mode}" --data-dir "${CLAUDE_PLUGIN_DATA}"` and show the user its output.
