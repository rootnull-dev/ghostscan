<p align="center">
  <img src="./assets/readme/hero.webp" width="100%" alt="GhostScan. See what others miss: know what is inside a project before Claude installs it. Illustration of a magnifying glass revealing a small green ghost hidden among files.">
</p>

<div align="center">

# GhostScan

### A free Claude Code plugin that checks software before it gets installed.

<a href="#quick-start"><img src="./assets/readme/badge-start.svg" height="32" alt="Start: install"></a>
<a href="THREAT_MODEL.md"><img src="./assets/readme/badge-threat-model.svg" height="32" alt="Read the threat model"></a>
<a href="SECURITY.md"><img src="./assets/readme/badge-report.svg" height="32" alt="Security: report a problem"></a>

<a href="CHANGELOG.md"><img src="./assets/readme/badge-version.svg" height="22" alt="Version 0.1.0 beta"></a>
<a href="LICENSE"><img src="./assets/readme/badge-license.svg" height="22" alt="License: Apache 2.0"></a>
<img src="./assets/readme/badge-claude.svg" height="22" alt="Claude Code 2.1.271 or newer">
<img src="./assets/readme/badge-python.svg" height="22" alt="Python 3.9 or newer">
<a href="#privacy"><img src="./assets/readme/badge-telemetry.svg" height="22" alt="Telemetry: none"></a>

</div>

<p align="center">
  <img src="./assets/readme/demo.gif" width="100%" alt="Animated demo. Claude is about to run npm install in a folder called cool-tool. GhostScan reads package.json first and finds a line that downloads a script and runs it. It shows HIGH RISK and Claude Code asks whether to proceed. The answer is No, and nothing is installed.">
  <br><sub>Re-created for this page with a harmless, made-up folder. GhostScan's report is word for word.</sub>
</p>

> [!NOTE]
> Version 0.1.0 is a beta, tested on a Mac with Apple silicon. Linux and Windows are untested.

---

## Overview

When Claude clones a project or is about to install one, GhostScan reads the files on your computer
and tells you in plain English what it noticed. You find out **before** anything runs.

**Key features**

- **Automatic**: reviews a folder when Claude clones it or is about to install from it
- **Read-only**: nothing inside the folder is ever run
- **Private**: no website, no account, no telemetry
- **No extra AI cost**: the scan itself makes no AI calls
- **Honest**: it says what it could not check, and never calls anything "safe"
- **You decide**: it can ask or block, but never approves anything for you

## When to use it

- **A repository someone sent you**: see what runs during install before it runs
- **A new skill, plugin or MCP server**: look for hidden instructions and broad permissions
- **A downloaded AI model**: look for code hidden inside the model file
- **Your own project**: check what others would see before you share it

## Quick start

You need Claude Code 2.1.271 or newer and Python 3.9 or newer.

```bash
# Add GhostScan and install it
claude plugin marketplace add rootnull-dev/ghostscan
claude plugin install ghostscan@ghostscan
```

Then start a new Claude Code session and type:

```
/ghostscan:status
```

From now on you mostly do nothing. To review a folder yourself, type `/ghostscan folder-name`.

<details>
<summary><b>Install from a downloaded copy instead</b></summary>

From the folder that contains this README:

```bash
claude plugin marketplace add ./
claude plugin install ghostscan@ghostscan
```

</details>

## How it works

<p align="center">
  <img src="./assets/readme/how-it-works.svg" width="100%" alt="How it works: 1. Claude clones a project. 2. GhostScan reads the files. 3. You get a verdict in your chat. 4. You decide; if something is risky or unclear, you are asked first.">
</p>

If Claude tries to download and install in one command, GhostScan tells it to do that in two steps,
so the review can happen in between.

You can also ask, or type a command:

| Ask Claude | Or type |
| --- | --- |
| "Is this folder safe to install?" | `/ghostscan folder-name` |
| "Show me the detailed report" | `/ghostscan:report detailed` |
| "Why was this flagged?" | `/ghostscan:report explain 1` |
| "Which checks completed?" | `/ghostscan:report technical` |
| | `/ghostscan:history`, `/ghostscan:settings`, `/ghostscan:help` |

Typed commands use no AI tokens. Claude Code prints "operation blocked by hook" above the answer.
That is normal: it means Claude did not need to be asked.

## What a report looks like

<p align="center">
  <img src="./assets/readme/terminal.svg" width="100%" alt="A GhostScan report in a terminal window with the verdict HIGH RISK. It lists a script that is downloaded and run during install, and hidden instructions in CLAUDE.md.">
  <br><sub>Real output from <code>python3 examples/demo.py risky</code>, a harmless folder made for the demo.</sub>
</p>

### The four verdicts

| Verdict | What it means |
| --- | --- |
| <img src="./assets/readme/verdict-low.svg" width="220" alt="LOW OBSERVED RISK"> | The completed checks found nothing significant. **Not a guarantee of safety** |
| <img src="./assets/readme/verdict-caution.svg" width="220" alt="CAUTION"> | Something deserves a look before you go on |
| <img src="./assets/readme/verdict-high.svg" width="220" alt="HIGH RISK"> | Serious evidence. Do not install until someone has reviewed it |
| <img src="./assets/readme/verdict-inconclusive.svg" width="220" alt="INCONCLUSIVE"> | Not enough could be checked. Treat it as not reviewed |

To see all four on harmless folders, run `python3 examples/demo.py`.

## What it looks for

<p align="center">
  <img src="./assets/readme/scan.webp" width="100%" alt="Illustration: a green scanning line passes through a dark cube of blocks and reveals a red one hidden inside.">
</p>

- **Install scripts**: commands that run by themselves during an install
- **Risky code**: download-and-run, hidden code, password and wallet access, persistence
- **Dependency sources**: packages that come from somewhere other than the public registries
- **AI instructions**: hidden text, manipulation of the assistant, automatic hooks, broad permissions
- **MCP configuration**: unpinned, unencrypted or over-privileged servers
- **File integrity**: published checksums, links that leave the folder, Git settings that run programs
- **AI model files**: code hidden in pickle-based models, read without loading them

If you already have [OSV-Scanner](https://github.com/google/osv-scanner),
[GuardDog](https://github.com/DataDog/guarddog),
[Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner) or
[ModelScan](https://github.com/protectai/modelscan), GhostScan uses them too when they fit the
folder. It never installs them, and a missing scanner is shown as not used, never as passed.

## What it cannot do

- It does not run anything, so it cannot see how software behaves once it runs.
- It cannot look inside packages that are downloaded *during* an install, such as
  `npm install some-package`. It tells you so.
- It sees only what Claude does. Your own terminal, `!` commands and `/plugin install` are not covered.
- It matches known patterns. A careful attacker can get past it.
- Known vulnerabilities are looked up only with OSV-Scanner installed and online lookups turned on,
  or its offline database present.

GhostScan helps you decide; it never approves anything on your behalf. The
[threat model](THREAT_MODEL.md) has the full list.

## Privacy

- Your code stays on your computer. There is no telemetry and no GhostScan server.
- One optional setting, off by default, lets OSV-Scanner send package **names and versions** to osv.dev.
- Reports are kept in the plugin's own data folder, readable only by you, with passwords and keys
  removed. `/ghostscan:history clear` deletes them.
- Claude receives a short summary: verdict, finding titles and file names. Quoted file content is
  shown to you, never to Claude.

## Good to know

<details>
<summary><b>Settings</b></summary>

Type `/config` in Claude Code and look for GhostScan.

| Setting | Default | Choices |
| --- | --- | --- |
| Automatic review | on | on, off |
| When something is found | `ask` | `notify` only tells you, `ask` asks first, `strict` also blocks HIGH RISK |
| Mode | `smart` | `local` keeps results from Claude, `smart` gives it a short note, `explain` lets it explain findings |
| Look up known problems online | off | on, off |

</details>

<details>
<summary><b>Tokens and speed</b></summary>

The scan itself makes no AI calls: GhostScan has no code that could make one. What you may still use:

| Situation | Text added for Claude |
| --- | --- |
| Typed command | none |
| Automatic review or a question to Claude | one short note, at most 900 characters, plus Claude's normal reply |
| Having the plugin installed | about 190 tokens per session (estimate from `claude plugin details`) |

Measured on an Apple silicon Mac with Python 3.9, built-in checks, small synthetic files
(`python3 scripts/benchmark.py`):

| Files | First scan | Repeated scan |
| ---: | ---: | ---: |
| 10 | 0.19 s | 0.19 s |
| 1,000 | 0.24 s | 0.21 s |
| 10,000 | 0.71 s | 0.40 s |

Peak memory was 38 MB, and an ordinary shell command took about 20 ms longer per hook call, or about
55 ms if it mentions something like "add" or "install". Real repositories have larger files: a 145 MB
tree took about 12 seconds. The optional scanners add seconds to a minute.

</details>

<details>
<summary><b>Try it without installing, update, uninstall</b></summary>

Try it for one session:

```
claude --plugin-dir ./plugin
```

Update:

```
claude plugin update ghostscan@ghostscan
```

Uninstall:

```
claude plugin uninstall ghostscan@ghostscan
claude plugin marketplace remove ghostscan
```

Uninstalling also deletes saved reports. If you ran GhostScan directly in a terminal, delete
`~/.ghostscan` too. Claude Code may keep an unused copy of the plugin in its own cache.

</details>

<details>
<summary><b>If something goes wrong</b></summary>

| Problem | Try |
| --- | --- |
| `/ghostscan` is unknown | Start a new session, then run `claude plugin list` |
| "python3: command not found" or a hook error | Install Python 3.9 or newer. On a Mac: `xcode-select --install` |
| INCONCLUSIVE | `/ghostscan:report technical` shows which check did not finish |
| A false alarm | `/ghostscan:report detailed` shows the evidence. Please open an issue |

</details>

---

[Threat model](THREAT_MODEL.md) · [Architecture](ARCHITECTURE.md) ·
[Integration decisions](docs/integrations.md) · [Claude Code behavior](docs/claude-code.md) ·
[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Third-party notices](THIRD_PARTY_NOTICES.md)

Apache-2.0. GhostScan is an independent project, not affiliated with or endorsed by Anthropic or the
scanner authors.
