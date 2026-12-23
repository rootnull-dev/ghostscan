# What Claude Code allows, and what GhostScan does with it

Checked 2026-12-23 against the official docs (code.claude.com/docs/en/hooks, plugins-reference,
skills, permissions, permission-modes) and Claude Code 2.1.346. "Tested" means seen in a real
session here, not only read.

| Mechanism | Use in GhostScan | Reaches the model? |
| --- | --- | --- |
| `UserPromptExpansion` hook, `decision: "block"` | Answers `/ghostscan:*` itself. Tested: 0 turns, 0 tokens | No |
| `PreToolUse` hook, `ask` or `deny` | Question or block before an install. Tested: `ask` holds with `--dangerously-skip-permissions`; in `-p` it becomes a refusal | The reason, when refused |
| `PostToolUse` hook, `systemMessage` | Shows the user the report after a clone | No |
| `PostToolUseFailure` hook | Same review when a clone worked but a later part of the command failed. Tested: `PostToolUse` does not fire then | No |
| `additionalContext` | Tells Claude the result in under 900 characters | Yes |
| `disable-model-invocation: true` | On every typed-only skill, so Claude cannot start them by itself | Short description at most |
| `userConfig` | Settings, shown in `/config` | No |
| Skills `scan` and `report` | Natural-language requests | Description always, body when used |

## Limits that come from Claude Code
- Text shown by a blocking `UserPromptExpansion` hook starts with a line that Claude Code adds:
  "UserPromptExpansion operation blocked by hook:". Nothing failed; it cannot be removed.
- Hook messages are plain text. No ANSI color, so reports in chat are uncolored.
- Every line of a hook's `systemMessage` starts with "PreToolUse:Bash says:". Automatic reviews are
  therefore short, and the full report is one command away.
- `systemMessage` is capped at 10,000 characters. GhostScan stops at 9,500.
- Hooks see only Claude's own tool calls: not `!` commands, `/plugin install`, other terminals,
  or processes that a command starts.
- If a hook cannot start or times out, Claude Code continues and shows a hook error. GhostScan
  stops its own review earlier (60 of 75 seconds, typed 140 of 150) and asks instead.
  `onFailure: "block"` exists, but on a machine without Python it would block every shell command.
- `userConfig` pickers need Claude Code 2.1.271 or newer.
- A user can turn off any plugin or hook. GhostScan is a safety net, not enforcement.
