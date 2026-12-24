---
description: Review a downloaded repository, package, skill, MCP server or file for security problems before it is installed or run. Use when the user asks whether something is safe, wants it scanned or checked, or gives a GitHub link to install.
argument-hint: "[folder]"
allowed-tools: Bash(python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" *)
---
Target: $ARGUMENTS (the current folder if empty)

1. If the target is a web address, clone it into a new folder with `git clone --depth 1` as a command of its own. Cloning copies files without running them. Do not install, build or run anything from it.
2. Run: `python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/ghostscan.py" scan "<folder>" --for-claude --mode "${user_config.mode}" --data-dir "${CLAUDE_PLUGIN_DATA}"`
   For a folder that holds several separate skills or projects, use `collection` in place of `scan`.
3. Tell the user the verdict word for word, the main findings with file and line, and what was not checked, in plain language. Mention that `/ghostscan:report` shows the full report.

The verdict comes from GhostScan's fixed rules. Do not change it, call the software safe, or read through the source to form a verdict of your own.
