# Privacy

GhostScan reads files on your computer and keeps its results there. It has no account, no server, no telemetry and no
code that talks to a network.

**What stays on your computer**

| Kept in GhostScan's data folder | What is in it | How long |
| --- | --- | --- |
| Reports | Verdicts, findings, file names, folder paths, short quotes with known kinds of passwords removed | The newest 150, older ones are deleted |
| File lists for comparisons | File names, short fingerprints, package names. No file content | The last three reviews of a folder |
| Accepted findings | The finding's title, project name, your reason, dates | 90 days, then marked expired until you clear them |
| A note of the last automatic review | When Claude Code last ran it, for `/ghostscan:doctor` | Until replaced |

Only your user account can read the folder. `/ghostscan:status` shows where it is. `/ghostscan:history clear` deletes
reports and file lists, `/ghostscan:decisions clear` deletes accepted findings, and uninstalling the plugin deletes all.

**What Claude sees**

| Mode | Claude gets |
| --- | --- |
| `local` | Nothing from a review |
| `smart` (default) | Verdict, finding titles, file names, at most 900 characters |
| `explain` | The same, and it may explain a finding when you ask |

Claude is a service by Anthropic, so what it sees leaves your computer under your agreement with them. Quoted file
content is shown to you and never put in that note. Commands you type are answered without Claude.

**What can go online**

- Nothing, by default.
- If you switch on "Look up known problems online" and have OSV-Scanner, it sends package **names and versions** to osv.dev.
- Claude, not GhostScan, downloads a repository when you ask it to review a link.
- Optional scanners are separate programs. GhostScan starts them with their online features off, where they have a switch.

**Files you export** leave out folder paths, quoted content and tool messages. They keep file names inside the project,
its public address and your reasons for accepted findings. Look through them before you share them.
