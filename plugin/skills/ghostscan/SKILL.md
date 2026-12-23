---
name: ghostscan
description: Review a folder before you install it
argument-hint: "[folder]"
disable-model-invocation: true
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" *)
---
Use the `ghostscan:scan` skill for: $ARGUMENTS
