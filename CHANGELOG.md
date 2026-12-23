# Changelog

## 0.1.0 (unreleased)

First local beta.

- GhostGuard: reviews a repository after Claude clones it and before Claude installs from it.
- GhostGuard also reviews skills, commands and agents that Claude copies, moves, links or unpacks into an
  assistant's folder, and folders given to `npx skills add`.
- GhostCore: seven built-in checks using only the Python standard library, plus optional adapters
  for OSV-Scanner, GuardDog, Skill Scanner and ModelScan.
- GhostReport: summary, detailed, technical and JSON reports inside the conversation.
- Commands that download and install in one step are split, so the review can happen in between.
- Local cache and history with a command to delete them.
