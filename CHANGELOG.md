# Changelog

## 0.2.0 (unreleased)

Trust and transparency: what the software could reach, what was checked, what changed, and what GhostScan did.

- **Permissions.** Reports show eight kinds of access, such as network, passwords and administrator rights, each as
  expected, review required, unexpected, unknown or not assessed. Read from the files, never observed.
- **Coverage.** Reports count the built-in checks that apply and finished, name optional scanners that were used,
  missing or not needed, and say what that leaves open. Coverage is kept apart from the verdict.
- **Comparison.** `/ghostscan:diff` compares a folder with its previous review: files, packages, findings, access
  and checks. Findings that were not checked again are never called resolved, and changes caused by an update of
  GhostScan or a scanner are listed separately.
- **Action taken.** Every automatic review states what GhostScan did, separately from the verdict.
- Finds hidden comments that ask an assistant for private files, and a plain "Don't tell the user", also when it is
  written with a curly apostrophe.
- `/ghostscan:doctor` tests GhostScan itself and says what is set up, what passed a test, and what Claude Code
  really ran.
- `/ghostscan:demo` shows made-up examples of all four verdicts.
- `/ghostscan:report permissions` and `/ghostscan:report coverage`.
- `/ghostscan:report` now opens the review that was shown last, also when it came from the cache.
- Tests on Linux, macOS and, as a trial, Windows; a release script with a reproducible zip and checksums.

Saved reviews from 0.1.0 still open. The first review of each folder after the update is a new one.

## 0.1.0

First local beta.

- GhostGuard: reviews a repository after Claude clones it and before Claude installs from it.
- GhostGuard also reviews skills, commands and agents that Claude copies, moves, links or unpacks into an
  assistant's folder, and folders given to `npx skills add`.
- GhostCore: seven built-in checks using only the Python standard library, plus optional adapters
  for OSV-Scanner, GuardDog, Skill Scanner and ModelScan.
- GhostReport: summary, detailed, technical and JSON reports inside the conversation.
- Commands that download and install in one step are split, so the review can happen in between.
- Local cache and history with a command to delete them.
