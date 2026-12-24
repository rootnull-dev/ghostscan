# Which systems and assistants

**Automatic** means GhostScan steps in by itself when the assistant is about to install something. **By hand** means you
run a check before you hand a folder over.

| Assistant | Automatic | By hand | State |
| --- | --- | --- | --- |
| Claude Code 2.1.271 or newer | Yes | Yes | Used and tested |
| Codex, Cursor, Gemini CLI, GitHub Copilot, Antigravity, ChatGPT | **No** | Yes, in a terminal | The engine does not depend on Claude Code. No integration was built or tested |
| Any other | **No** | Yes, in a terminal | |

`installed` also looks in the skill folders of Codex, Cursor and Gemini CLI, and in `.agents/skills`.

| System | State |
| --- | --- |
| macOS, Apple silicon | 0.2.0 was used by hand in Claude Code. 0.3.0 was not yet |
| macOS, Intel | Automatic tests only |
| Linux | 0.3.0: all tests, commands run by hand in a terminal, not in a live Claude Code session |
| Windows, PowerShell | A trial run in the automatic tests. Do not rely on it yet |

Python 3.9 or newer is needed, and nothing else.

Reports work without color (`NO_COLOR` is respected), without Unicode, and in narrow windows. Color never carries a
meaning that the words do not.
