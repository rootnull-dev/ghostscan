<p align="center"><img src="assets/ghostscan.svg" alt="GhostScan" width="760"></p>
<p align="center"><b>See what others miss.</b></p>

GhostScan is a free Claude Code plugin that reviews software **before** Claude installs it. It
reads the files on your computer, tells you in plain English what it noticed, and never runs any of
it. The result appears in your conversation: no website, no account, no extra AI cost for the scan.

> Status: 0.1.0, a local beta. It has not been published yet.

![A HIGH RISK report from the demo](docs/images/risky.svg)

*Real output from `python3 examples/demo.py risky`, a harmless folder made for the demo.*

## Install

You need Claude Code 2.1.271 or newer and Python 3.9 or newer (`python3 --version`). There is
nothing else to install. From the folder that contains this README:

```
claude plugin marketplace add ./
claude plugin install ghostscan@ghostscan
```

Start a new Claude Code session and type `/ghostscan:status` to check that it works.

To try it without installing: `claude --plugin-dir ./plugin`

## Use

Mostly, you do nothing. When Claude clones a repository, GhostScan reviews it. When Claude is about
to install from a folder and something looks wrong or could not be checked, you are asked first. If
Claude tries to download and install in one command, GhostScan tells it to do that in two steps, so
the review can happen in between.

You can also ask, or type a command:

| Ask Claude | Or type |
| --- | --- |
| "Is this folder safe to install?" | `/ghostscan folder-name` |
| "Show me the detailed report" | `/ghostscan:report detailed` |
| "Why was this flagged?" | `/ghostscan:report explain 1` |
| "Which checks completed?" | `/ghostscan:report technical` |
| | `/ghostscan:history`, `/ghostscan:settings`, `/ghostscan:help` |

Typed commands are answered by GhostScan itself and use no AI tokens. Claude Code prints
"operation blocked by hook" above those answers. That line is normal: it means Claude did not need
to be asked.

### The four verdicts

| Verdict | Meaning |
| --- | --- |
| LOW OBSERVED RISK | The completed checks found nothing significant. **Not a guarantee of safety** |
| CAUTION | Something deserves a look before you go on |
| HIGH RISK | Serious evidence. Do not install until someone has reviewed it |
| INCONCLUSIVE | Not enough could be checked. Treat it as not reviewed |

To see all four on harmless folders, run `python3 examples/demo.py`.

## What it checks

Seven checks are built in:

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

[THREAT_MODEL.md](THREAT_MODEL.md) has the full list. GhostScan helps you decide; it does not decide
for you, and it never approves anything on your behalf.

## Privacy

- Your code stays on your computer. There is no telemetry and no GhostScan server.
- One optional setting, off by default, lets OSV-Scanner send package **names and versions** to osv.dev.
- Reports are kept in the plugin's own data folder, readable only by you, with passwords and keys
  removed. `/ghostscan:history clear` deletes them.
- Claude receives a short summary: verdict, finding titles and file names. Quoted file content is
  shown to you, never to Claude.

## Tokens and speed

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
55 ms if it mentions something like "add" or "install". Real
repositories have larger files: a 145 MB tree took about 12 seconds. The optional scanners add
seconds to a minute.

## Settings

Type `/config` in Claude Code and look for GhostScan.

| Setting | Default | Choices |
| --- | --- | --- |
| Automatic review | on | on, off |
| When something is found | `ask` | `notify` only tells you, `ask` asks first, `strict` also blocks HIGH RISK |
| Mode | `smart` | `local` keeps results from Claude, `smart` gives it a short note, `explain` lets it explain findings |
| Look up known problems online | off | on, off |

## Update and uninstall

```
claude plugin update ghostscan@ghostscan
```

```
claude plugin uninstall ghostscan@ghostscan
claude plugin marketplace remove ghostscan
```

Uninstalling also deletes saved reports. If you ran GhostScan directly in a terminal, delete
`~/.ghostscan` too. Claude Code may keep an unused copy of the plugin in its own cache.

## If something goes wrong

| Problem | Try |
| --- | --- |
| `/ghostscan` is unknown | Start a new session, then run `claude plugin list` |
| "python3: command not found" or a hook error | Install Python 3.9 or newer. On a Mac: `xcode-select --install` |
| INCONCLUSIVE | `/ghostscan:report technical` shows which check did not finish |
| A false alarm | `/ghostscan:report detailed` shows the evidence. Please open an issue |

## Platforms

Tested on macOS with Apple silicon. Linux should work but has not been tested. On Windows it needs a
`python3` command and is untested.

## More

[Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) ·
[Integration decisions](docs/integrations.md) · [Claude Code behavior](docs/claude-code.md) ·
[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Third-party notices](THIRD_PARTY_NOTICES.md)

Apache-2.0. GhostScan is an independent project, not affiliated with or endorsed by Anthropic or the
scanner authors.
